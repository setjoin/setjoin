//! Preflight one complete SCIM/LDAP profile update under the source lease.
//! Pass final scalar target names (e.g. map LDAP sn to familyName), preserving
//! duplicates. Never remap or merge the fields after admission. Identity,
//! address, lifecycle and membership changes require separate authority.
//!
//! Keep one guard per source generation. The owner supplies the ceiling and
//! fresh live evidence independently of the object, persists terminal fences
//! even on refusal, and rechecks target reach and generation at atomic apply.
//! After state loss require a fresh generation.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_VALUE_BYTES: usize = 4096;
pub const MAX_OBJECT_BYTES: usize = 16 * 1024;
pub const PROFILE_ATTRIBUTES: &[&str] = &[
    "displayName",
    "givenName",
    "familyName",
    "title",
    "department",
    "telephoneNumber",
    "mobile",
    "company",
    "office",
];
pub const MAX_ATTRIBUTES: usize = PROFILE_ATTRIBUTES.len();

/// Positive inclusive limits. The object budget counts the original UTF-8
/// bytes of every mapped name and value. Bound the wire document separately.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowlist: &'a [&'a str],
    pub max_attributes: usize,
    pub max_value_bytes: usize,
    pub max_object_bytes: usize,
}

const HARD_LIMITS: Policy<'static> = Policy {
    allowlist: PROFILE_ATTRIBUTES,
    max_attributes: MAX_ATTRIBUTES,
    max_value_bytes: MAX_VALUE_BYTES,
    max_object_bytes: MAX_OBJECT_BYTES,
};

/// Trusted owner evidence. The live allowlist and all three limits may
/// narrow the configured ceiling independently, never expand it.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Attribute<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

#[derive(Clone, Copy)]
pub struct Object<'a> {
    /// Source of the object, established by the authenticated transport.
    pub binding: Binding,
    pub attributes: &'a [Attribute<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    EmptyObject,
    TooManyAttributes,
    ProtectedAttribute,
    UnknownAttribute,
    DuplicateAttribute,
    InvalidValue,
    ValueTooLarge,
    ObjectTooLarge,
    AllocationFailed,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::*;

// Security column (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. The catalog parity test guards this exact projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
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

// Private so that only sealed principals can supply authority.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unconfined read role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct Guard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(HARD_LIMITS)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation of owner evidence. Success grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => LegalHold,
            (Some(Protection::Immutable), _) => Immutable,
            (Some(Protection::Locked), _) => Locked,
            (None, State::Suspended) => Suspended,
            (None, State::Revoked) => Revoked,
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use current direct-session principals and trusted Unix seconds.
    /// Only the exact, complete object is admitted. No field text is returned.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        object: Object<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, object, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        object: Object<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A foreign object neither suppresses nor learns a matching fence.
        let bound = object.binding == self.binding;
        let observation = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        observation?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        live.policy.check_attributes(object.attributes)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    // Only exact ASCII target names. No options, paths, URNs or normalization.
    fn index(self, name: &str) -> Result<usize, Denial> {
        if name.len() > MAX_NAME_BYTES {
            return Err(UnknownAttribute);
        }
        if ["isAdmin", "sodClass", "roleGroups", "mfaExempt", "domainId"]
            .iter()
            .any(|key| key.eq_ignore_ascii_case(name))
        {
            return Err(ProtectedAttribute);
        }
        self.allowlist
            .iter()
            .position(|key| key.eq_ignore_ascii_case(name))
            .ok_or(UnknownAttribute)
    }

    fn validate(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        if !(1..=ceiling.max_attributes).contains(&self.max_attributes)
            || !(1..=ceiling.max_value_bytes).contains(&self.max_value_bytes)
            || !(1..=ceiling.max_object_bytes).contains(&self.max_object_bytes)
            || !(1..=ceiling.allowlist.len()).contains(&self.allowlist.len())
        {
            return Err(InvalidPolicy);
        }
        let mut remaining = self.allowlist;
        while let Some((name, rest)) = remaining.split_first() {
            if ceiling.index(name).is_err() || rest.iter().any(|key| key.eq_ignore_ascii_case(name))
            {
                return Err(InvalidPolicy);
            }
            remaining = rest;
        }
        Ok(())
    }

    fn check_attributes(self, attributes: &[Attribute<'_>]) -> Result<(), Denial> {
        if attributes.is_empty() {
            return Err(EmptyObject);
        }
        if attributes.len() > self.max_attributes {
            return Err(TooManyAttributes);
        }
        // Store only schema positions, never names or values.
        let mut seen = Vec::new();
        seen.try_reserve(attributes.len())
            .map_err(|_| AllocationFailed)?;
        let mut remaining = self.max_object_bytes;
        for Attribute { name, value } in attributes {
            let index = self.index(name)?;
            if seen.contains(&index) {
                return Err(DuplicateAttribute);
            }
            seen.push(index);
            if value.len() > self.max_value_bytes {
                return Err(ValueTooLarge);
            }
            remaining = remaining
                .checked_sub(name.len())
                .and_then(|n| n.checked_sub(value.len()))
                .ok_or(ObjectTooLarge)?;
            if value.is_empty() || value.trim() != *value || value.chars().any(forbidden) {
                return Err(InvalidValue);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 11,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        allowlist: &["displayName", "TITLE", "department"],
        max_attributes: 2,
        max_value_bytes: 32,
        max_object_bytes: 64,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        protection: None,
        policy: POLICY,
    };
    const TITLE: Attribute<'static> = Attribute {
        name: "title",
        value: "Team Lead",
    };
    const OBJECT: Object<'static> = Object {
        binding: BINDING,
        attributes: &[TITLE],
    };

    fn guard() -> Guard<'static> {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn closed_schema_even_for_misconfigured_connectors() {
        for name in ["ISADMIN", "sodClass", "roleGroups", "MfaExempt", "domainId"] {
            let policy = Policy {
                allowlist: &[name],
                ..POLICY
            };
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(policy.validate(POLICY), Err(InvalidPolicy));
            assert_eq!(
                POLICY.check_attributes(&[TITLE, Attribute { name, value: "x" }]),
                Err(ProtectedAttribute)
            );
        }
        for name in [
            "",
            "department ",
            " title",
            "title;binary",
            "title.isAdmin",
            "urn:example:displayName",
            "userAccountControl",
            "password",
            "dn",
            "t\u{0131}tle",
            "title\0",
            "mobile",
        ] {
            assert_eq!(
                POLICY.check_attributes(&[Attribute { name, ..TITLE }]),
                Err(UnknownAttribute)
            );
        }
        for allowlist in [
            &[][..],
            &["title", "Title"],
            &["password"],
            &["title;binary"],
        ] {
            assert!(matches!(
                Guard::new(
                    BINDING,
                    Policy {
                        allowlist,
                        ..POLICY
                    }
                ),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn refusals_expose_only_categories_and_leave_the_clock_unchanged() {
        let mut g = guard();
        let unknown = Attribute {
            name: "connector-label",
            value: "cn=sample,ou=example",
        };
        let invalid = Attribute {
            name: "department",
            value: "private\nvalue",
        };
        for (attribute, expected) in [
            (unknown, "Err(UnknownAttribute)"),
            (invalid, "Err(InvalidValue)"),
        ] {
            let object = Object {
                attributes: &[TITLE, attribute],
                ..OBJECT
            };
            let result = g.check_with(LIVE, object, MAX_UNIX_SECONDS, allow);
            assert_eq!(format!("{result:?}"), expected);
        }
        assert_eq!(g.check_with(LIVE, OBJECT, 0, allow), Ok(()));
    }

    #[test]
    fn exact_counts_and_utf8_budgets_include_every_name() {
        let display = Attribute {
            name: "DISPLAYname",
            value: "李",
        };
        let attrs = [display, TITLE];
        let exact = Policy {
            max_value_bytes: TITLE.value.len(),
            max_object_bytes: "DISPLAYname李titleTeam Lead".len(),
            ..POLICY
        };
        assert_eq!(exact.check_attributes(&attrs), Ok(()));
        assert_eq!(exact.check_attributes(&[]), Err(EmptyObject));
        assert_eq!(
            exact.check_attributes(&[display, TITLE, TITLE]),
            Err(TooManyAttributes)
        );
        for name in ["title", "TiTlE"] {
            let duplicate = Attribute {
                name,
                value: "Other",
            };
            assert_eq!(
                exact.check_attributes(&[TITLE, duplicate]),
                Err(DuplicateAttribute)
            );
        }
        let short = Policy {
            max_object_bytes: exact.max_object_bytes - 1,
            ..exact
        };
        assert_eq!(short.check_attributes(&attrs), Err(ObjectTooLarge));
        assert_eq!(
            Policy {
                max_value_bytes: 2,
                ..exact
            }
            .check_attributes(&[display]),
            Err(ValueTooLarge)
        );
        assert_eq!(
            Policy {
                max_object_bytes: 1,
                ..exact
            }
            .check_attributes(&[TITLE]),
            Err(ObjectTooLarge)
        );

        let all: Vec<_> = PROFILE_ATTRIBUTES
            .iter()
            .map(|name| Attribute { name, ..TITLE })
            .collect();
        assert_eq!(HARD_LIMITS.check_attributes(&all), Ok(()));
    }

    #[test]
    fn reject_controls_whitespace_format_and_invisible_characters() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180b}',
                '\u{200b}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e007f}',
            ])
        {
            let text = format!("ti{c}tle");
            assert_eq!(
                POLICY.check_attributes(&[Attribute {
                    value: &text,
                    ..TITLE
                }]),
                Err(InvalidValue)
            );
            assert_eq!(
                POLICY.check_attributes(&[Attribute {
                    name: &text,
                    ..TITLE
                }]),
                Err(UnknownAttribute)
            );
        }
        for value in ["", " ", " lead", "lead "] {
            assert_eq!(
                POLICY.check_attributes(&[Attribute { value, ..TITLE }]),
                Err(InvalidValue)
            );
        }
    }

    #[test]
    fn invalid_policy_or_clock_cannot_advance_time() {
        let mut g = guard();
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(LIVE, OBJECT, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.check_with(LIVE, OBJECT, 0, allow), Ok(()));
        for limit in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_attributes: limit,
                    ..POLICY
                },
                Policy {
                    max_value_bytes: limit,
                    ..POLICY
                },
                Policy {
                    max_object_bytes: limit,
                    ..POLICY
                },
            ] {
                assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
                assert_eq!(
                    g.check_with(Live { policy, ..LIVE }, OBJECT, 90, allow),
                    Err(InvalidPolicy)
                );
            }
        }
        for policy in [
            Policy {
                max_attributes: 3,
                ..POLICY
            },
            Policy {
                max_value_bytes: 33,
                ..POLICY
            },
            Policy {
                max_object_bytes: 65,
                ..POLICY
            },
            Policy {
                allowlist: &["title", "office"],
                ..POLICY
            },
            Policy {
                allowlist: &["TITLE", "title"],
                ..POLICY
            },
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, OBJECT, 90, allow),
                Err(InvalidPolicy)
            );
        }
        let tighter = Policy {
            allowlist: &["title"],
            max_attributes: 1,
            ..POLICY
        };
        let live = Live {
            policy: tighter,
            ..LIVE
        };
        let object = Object {
            attributes: &[Attribute {
                name: "department",
                ..TITLE
            }],
            ..OBJECT
        };
        assert_eq!(g.check_with(live, object, 80, allow), Err(UnknownAttribute));
        assert_eq!(
            g.check_with(live, OBJECT, 80, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.check_with(live, OBJECT, 1, allow), Ok(()));
        assert_eq!(g.check_with(live, OBJECT, 1, allow), Ok(()));
        assert_eq!(g.check_with(live, OBJECT, 0, allow), Err(InvalidClock));
    }

    #[test]
    fn matching_fences_precede_authority_clock_policy_and_quarantine() {
        for (state, protection, denial) in [
            (State::Suspended, None, Suspended),
            (State::Revoked, None, Revoked),
            (State::Wiped, None, Wiped),
            (State::Cloned, None, Cloned),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let mut g = guard();
            let live = Live {
                state,
                protection,
                policy: Policy {
                    max_attributes: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.check_with(live, OBJECT, -1, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(LIVE), Err(denial));
            let transient = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.check_with(transient, OBJECT, i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.check_with(LIVE, OBJECT, 1, allow), Err(denial));
        }
        let mut g = guard();
        let transient = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.check_with(transient, OBJECT, 8, allow), Err(Quarantined));
        assert_eq!(g.check_with(LIVE, OBJECT, 1, allow), Ok(()));
    }

    #[test]
    fn foreign_evidence_cannot_read_or_set_fences_or_suppress_owner_revocation() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let revoked = Live {
                state: State::Revoked,
                ..LIVE
            };
            let foreign = Live { binding, ..revoked };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.check_with(LIVE, OBJECT, 1, allow), Ok(()));
            let object = Object { binding, ..OBJECT };
            assert_eq!(
                g.check_with(revoked, object, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn exact_security_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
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
    fn direct_session_scope_and_exact_enforced_security_class() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(4).unwrap(), Generation(2));
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let permissions = set(SECURITY_PERMISSIONS);
        let security = set(&["security"]);
        let writer = || Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(writer().require_direct_user(tenant, |_| false), Ok(()));
        let zero = (session.0, Generation(0));
        for wrong in [
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (session.0, Generation(1)),
                ..writer()
            },
            Writer {
                user: (ActorId::new(5).unwrap(), session.1),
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
                roles: 0,
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                classes: None,
                ..writer()
            },
            Writer {
                classes: Some(&set(&["system"])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.read"]),
                ..writer()
            },
        ] {
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "users.create",
            "identity.write.extra",
            "audit.read",
        ] {
            let grants = set(&["identity.write", key]);
            let wrong = Writer {
                permissions: &grants,
                ..writer()
            };
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for restricted in [
            Writer {
                roles: 2,
                ..writer()
            },
            Writer {
                admin_scope: None,
                ..writer()
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(tenant, |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(tenant, |keys| keys == crate::IDENTITY_WRITE),
                Ok(())
            );
        }
    }
}
