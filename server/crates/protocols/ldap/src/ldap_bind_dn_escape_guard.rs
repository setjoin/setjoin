//! RFC 4514 textual name admission for one authenticated LDAP bind. Serialize
//! observations and admissions and discard this guard on rebind. Supply the
//! original wire spelling. Only single-valued RDNs are accepted. Never split
//! or interpolate decoded values back into a DN. The host must separately
//! verify the complete name against the authenticated identity and tenant base.
#![forbid(unsafe_code)]

pub use crate::dn_depth_guard::{DnError, MAX_DN_BYTES, MAX_ESCAPES, MAX_RDNS};
pub use crate::ldap_filter_ast_depth_guard::Authority;
pub use crate::ldap_modify_dn_move_guard::{Generation, State};
use std::collections::BTreeSet;
use std::str::Chars;
use Denial::*;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Server-issued identifier unique to this successful bind.
    pub bind_id: u64,
    pub generation: Generation,
}

pub const CN: u8 = 1;
pub const OU: u8 = 2;
pub const UID: u8 = 4;
pub const DC: u8 = 8;
pub const ALL_ATTRIBUTES: u8 = CN | OU | UID | DC;

/// Inclusive wire limits. Exact RFC 4519 OIDs share their descriptor's bit.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_dn_bytes: usize,
    pub max_rdns: usize,
    pub allowed_attributes: u8,
    pub allow_numeric_oids: bool,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_DN_BYTES).contains(&self.max_dn_bytes)
            || !(1..=MAX_RDNS).contains(&self.max_rdns)
            || self.allowed_attributes == 0
            || self.allowed_attributes & !ALL_ATTRIBUTES != 0
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_attributes = self.allowed_attributes & live.allowed_attributes;
        if allowed_attributes == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            max_dn_bytes: self.max_dn_bytes.min(live.max_dn_bytes),
            max_rdns: self.max_rdns.min(live.max_rdns),
            allowed_attributes,
            allow_numeric_oids: self.allow_numeric_oids && live.allow_numeric_oids,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy,
}

pub struct Request<'a> {
    /// Capture independently of live evidence when the request is queued.
    pub binding: Binding,
    pub dn: &'a str,
}

/// Internal categories only. Send a uniform refusal with empty matched DN.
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
    InvalidDn(DnError),
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. Keep the same scoped directory grant as the other bind guards.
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
    domain: Option<i64>,
    generation: Generation,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            domain: user.domain_id(),
            generation: Generation(user.generation().0),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: Generation(admin.generation().0),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(&[WRITE]),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }
}

impl Actor<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(binding.tenant_id)
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        if admin.id != self.id
            || admin.generation != self.generation
            || admin.admin_scope != Some(binding.tenant_id)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || admin
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || admin.permissions.len() > SECURITY_PERMISSIONS.len()
            || !admin.permissions.contains(WRITE)
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct LdapBindDnEscapeGuard {
    binding: Binding,
    owner: i64,
    administrative: bool,
    state: State,
    held_floor: Policy,
    last_now: i64,
}

impl LdapBindDnEscapeGuard {
    /// Pin the authenticated owner and whether this bind requires a fresh
    /// administrative grant. Neither mode grants a naming policy exception.
    pub fn new(binding: Binding, authority: Authority<'_>, policy: Policy) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), policy)
    }

    fn bind(binding: Binding, actor: Actor<'_>, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.bind_id == 0 || binding.generation == Generation(0) {
            return Err(InvalidBinding);
        }
        actor.authorize(binding)?;
        policy.validate()?;
        Ok(Self {
            binding,
            owner: actor.id,
            administrative: actor.admin.is_some(),
            state: State::Active,
            held_floor: policy,
            last_now: 0,
        })
    }

    /// Trusted bind-wide evidence needs no clock, policy or principal.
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

    pub fn admit(
        &mut self,
        request: Request<'_>,
        live: Live,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'a>(
        &mut self,
        request: Request<'_>,
        live: Live,
        actor: impl FnOnce() -> Option<Actor<'a>>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.state)?;
        let actor = actor().ok_or(Forbidden)?;
        actor.authorize(self.binding)?;
        if actor.id != self.owner || actor.admin.is_some() != self.administrative {
            return Err(Forbidden);
        }
        if live.quarantined {
            return Err(Quarantined);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(InvalidClock);
        }
        // A bad wire name cannot undo a valid, authorized policy update.
        self.held_floor = floor;
        self.last_now = now;
        check_dn(request.dn, floor).map_err(InvalidDn)
    }
}

fn attribute(name: &str, allow_numeric_oids: bool) -> Option<u8> {
    [
        ("cn", "2.5.4.3", CN),
        ("ou", "2.5.4.11", OU),
        ("uid", "0.9.2342.19200300.100.1.1", UID),
        ("dc", "0.9.2342.19200300.100.1.25", DC),
    ]
    .into_iter()
    .find(|(key, oid, _)| name.eq_ignore_ascii_case(key) || (allow_numeric_oids && name == *oid))
    .map(|(_, _, bit)| bit)
}

fn check_dn(dn: &str, policy: Policy) -> Result<(), DnError> {
    if dn.len() > policy.max_dn_bytes {
        return Err(DnError::TooLong);
    }
    // Every escape shrinks the input. One fallible reservation covers all
    // values, and only literal wire commas can start another RDN.
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(dn.len())
        .map_err(|_| DnError::AllocationFailed)?;
    let mut input = dn.chars();
    let mut escapes = MAX_ESCAPES;
    for _ in 0..policy.max_rdns {
        let (name, rest) = input
            .as_str()
            .split_once('=')
            .ok_or(DnError::InvalidSyntax)?;
        let bit =
            attribute(name, policy.allow_numeric_oids).ok_or(DnError::UnsupportedAttribute)?;
        if policy.allowed_attributes & bit == 0 {
            return Err(DnError::UnsupportedAttribute);
        }
        input = rest.chars();
        decoded.clear();
        let mut trailing_space = false;
        let more = loop {
            match input.next() {
                None => break false,
                Some(',') => break true,
                Some(' ' | '#') if decoded.is_empty() => return Err(DnError::InvalidSyntax),
                Some('"' | '+' | ';' | '<' | '=' | '>') => return Err(DnError::InvalidSyntax),
                Some('\\') => {
                    escapes = escapes.checked_sub(1).ok_or(DnError::TooManyEscapes)?;
                    decoded.push(escape(&mut input).ok_or(DnError::InvalidEscape)?);
                    trailing_space = false;
                }
                Some(c) => {
                    decoded.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    trailing_space = c == ' ';
                }
            }
        };
        if decoded.is_empty() || trailing_space {
            return Err(DnError::InvalidSyntax);
        }
        let value = std::str::from_utf8(&decoded).map_err(|_| DnError::InvalidText)?;
        if value.trim().is_empty() || value.chars().any(forbidden) {
            return Err(DnError::InvalidText);
        }
        if !more {
            return Ok(());
        }
        if input.as_str().is_empty() {
            return Err(DnError::InvalidSyntax);
        }
    }
    Err(DnError::TooDeep)
}

fn escape(input: &mut Chars<'_>) -> Option<u8> {
    let first = input.next()?;
    if matches!(
        first,
        ' ' | '#' | '"' | '+' | ',' | ';' | '<' | '=' | '>' | '\\'
    ) {
        return u8::try_from(first).ok();
    }
    let high = first.to_digit(16)?;
    let low = input.next()?.to_digit(16)?;
    u8::try_from((high << 4) | low).ok()
}

// Apply the GAL bind text exclusions after assembling UTF-8 for each RDN,
// so hex escapes cannot hide controls, direction changes or invisible text.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{LdapBindDnEscapeGuard as Guard, *};
    use DnError::*;

    const BIND: Binding = Binding {
        tenant_id: 7,
        bind_id: 19,
        generation: Generation(3),
    };
    const USER: Actor<'static> = Actor {
        id: 41,
        domain: Some(BIND.tenant_id),
        generation: BIND.generation,
        direct: true,
        admin: None,
    };
    const POLICY: Policy = Policy {
        max_dn_bytes: MAX_DN_BYTES,
        max_rdns: MAX_RDNS,
        allowed_attributes: ALL_ATTRIBUTES,
        allow_numeric_oids: true,
    };
    const LIVE: Live = Live {
        binding: BIND,
        state: State::Active,
        quarantined: false,
        policy: POLICY,
    };

    fn request(dn: &str) -> Request<'_> {
        Request { binding: BIND, dn }
    }

    fn run(g: &mut Guard, dn: &str, policy: Policy, now: i64) -> Result<(), Denial> {
        g.admit_as(request(dn), Live { policy, ..LIVE }, || Some(USER), now)
    }

    #[test]
    fn consumes_escapes_once_and_only_counts_real_rdn_boundaries() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        for dn in [
            r#"Cn=\#a\;b\<c\>d\"e\\f\=g\,h\+i,UID=\ x\ ,ou=Team,dc=test"#,
            r"uid=\23a\20,ou=J\C3\b6rg,dc=例",
            r"2.5.4.3=x,2.5.4.11=y,0.9.2342.19200300.100.1.1=z,0.9.2342.19200300.100.1.25=w",
            r"cn=a\\00\5C0D",
        ] {
            run(&mut g, dn, POLICY, 0)?;
        }
        let one = Policy {
            max_rdns: 1,
            ..POLICY
        };
        run(&mut g, r"cn=a\,b\2Cc\2bd\\\,e", one, 0)?;
        assert_eq!(run(&mut g, r"cn=a\\,dc=x", one, 0), Err(InvalidDn(TooDeep)));
        Ok(())
    }

    #[test]
    fn refuses_injection_empty_components_and_invalid_octets() {
        for dn in [
            "",
            "cn",
            "=a",
            "cn=",
            "cn=a,",
            ",cn=a",
            "cn=a,,dc=b",
            "cn=a,dc=",
            "cn= x",
            "cn=x ",
            "cn=x ,ou=y",
            "cn=#040161",
            "cn=\"x\"",
            "cn=<x",
            "cn=x>",
            "cn=x;y",
            "cn=x=y",
            "cn=x+uid=y",
            "cn=x,y",
            r"cn=\20\ ",
            r"cn=x\",
            r"cn=\0",
            r"cn=\0g",
            r"cn=\z0",
            r"cn=\é",
            r"cn=\ff",
            r"cn=\c0\80",
            r"cn=\ed\a0\80",
            r"cn=\C3,dc=\a9",
            r"cn=\e2\80",
        ] {
            assert!(check_dn(dn, POLICY).is_err());
        }
        for name in [
            " cn",
            "cn ",
            "cn;binary",
            "member",
            "2.5.4.03",
            r"c\6e",
            "c\u{fe00}n",
        ] {
            assert_eq!(
                check_dn(&format!("cn=a,{name}=b"), POLICY),
                Err(UnsupportedAttribute)
            );
        }
    }

    #[test]
    fn raw_and_hex_encoded_controls_and_invisibles_are_equivalent() {
        let excluded = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{1680}',
                '\u{180e}',
                '\u{202f}',
                '\u{205f}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e007f}',
            ])
            .chain('\u{2000}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}');
        for c in excluded {
            let hex: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02X}"))
                .collect();
            for value in [c.to_string(), hex] {
                assert_eq!(
                    check_dn(&format!("cn=a,ou=x{value}y"), POLICY),
                    Err(InvalidText)
                );
            }
        }
    }

    #[test]
    fn wire_and_escape_budgets_are_inclusive_and_shared() {
        let prefix = r"cn=é\2C,dc=";
        let full = format!("{prefix}{}", "x".repeat(MAX_DN_BYTES - prefix.len()));
        assert_eq!(check_dn(&full, POLICY), Ok(()));
        assert_eq!(check_dn(&format!("{full}x"), POLICY), Err(TooLong));
        let deep = [r"ou=a\,b"; MAX_RDNS].join(",");
        assert_eq!(check_dn(&deep, POLICY), Ok(()));
        assert_eq!(check_dn(&format!("{deep},dc=c"), POLICY), Err(TooDeep));
        let escaped = format!(r"cn={},ou=\+", r"\41".repeat(MAX_ESCAPES - 1));
        assert_eq!(check_dn(&escaped, POLICY), Ok(()));
        assert_eq!(
            check_dn(&format!(r"{escaped}\2C"), POLICY),
            Err(TooManyEscapes)
        );
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_a_denied_name() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        let first = Policy {
            max_rdns: 1,
            allowed_attributes: CN | OU,
            ..POLICY
        };
        run(&mut g, "ou=x", first, 1)?;
        let next = Policy {
            max_dn_bytes: 12,
            allowed_attributes: CN | DC,
            allow_numeric_oids: false,
            ..POLICY
        };
        assert_eq!(
            run(&mut g, "ou=x", next, 2),
            Err(InvalidDn(UnsupportedAttribute))
        );
        for (dn, reason) in [
            ("cn=x,cn=y", TooDeep),
            (r"cn=é\2c\2cxx", TooLong),
            ("DC=x", UnsupportedAttribute),
            ("ou=x", UnsupportedAttribute),
            ("2.5.4.3=x", UnsupportedAttribute),
        ] {
            assert_eq!(run(&mut g, dn, POLICY, 2), Err(InvalidDn(reason)));
        }
        run(&mut g, r"cn=é\2c\2cx", POLICY, 2)
    }

    #[test]
    fn disjoint_intersection_preserves_floor_and_clock() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        let held = Policy {
            allowed_attributes: CN | DC,
            ..POLICY
        };
        run(&mut g, "cn=a", held, 3)?;
        let disjoint = Policy {
            max_dn_bytes: 4,
            max_rdns: 1,
            allowed_attributes: UID | OU,
            allow_numeric_oids: false,
        };
        disjoint.validate()?;
        assert_eq!(run(&mut g, "ou=x", disjoint, 99), Err(InvalidPolicy));
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 3);
        run(&mut g, "2.5.4.3=x,dc=y", POLICY, 3)
    }

    #[test]
    fn invalid_policy_or_clock_never_commits_partial_updates() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        for bad in [
            Policy {
                max_dn_bytes: 0,
                ..POLICY
            },
            Policy {
                max_dn_bytes: MAX_DN_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_rdns: 0,
                ..POLICY
            },
            Policy {
                max_rdns: usize::MAX,
                ..POLICY
            },
            Policy {
                allowed_attributes: 0,
                ..POLICY
            },
            Policy {
                allowed_attributes: u8::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::bind(BIND, USER, bad), Err(InvalidPolicy)));
            assert_eq!(run(&mut g, "", bad, 99), Err(InvalidPolicy));
        }
        run(&mut g, "dc=x", POLICY, 0)?;
        assert_eq!(run(&mut g, "", POLICY, 2), Err(InvalidDn(InvalidSyntax)));
        let tighter = Policy {
            allowed_attributes: OU,
            ..POLICY
        };
        for now in [-1, 1, i64::MAX] {
            assert_eq!(run(&mut g, "", tighter, now), Err(InvalidClock));
            assert!(g.held_floor == POLICY);
            assert_eq!(g.last_now, 2);
        }
        run(&mut g, "cn=x", POLICY, 2)
    }

    #[test]
    fn both_bindings_must_match_before_observation_or_disclosure() -> Result<(), Denial> {
        for invalid in [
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
                Guard::bind(invalid, USER, POLICY),
                Err(InvalidBinding)
            ));
        }
        for foreign in [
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
            let mut g = Guard::bind(BIND, USER, POLICY)?;
            let live = Live {
                state: State::Compromised,
                quarantined: true,
                ..LIVE
            };
            for state in [State::Active, State::Revoked] {
                let _ = g.observe(BIND, state);
                assert_eq!(g.observe(foreign, State::LegalHold), Err(BindingMismatch));
                let other = Request {
                    binding: foreign,
                    dn: "",
                };
                assert_eq!(g.admit(other, live, None, -1), Err(BindingMismatch));
                let stale = Live {
                    binding: foreign,
                    ..live
                };
                assert_eq!(g.admit(request(""), stale, None, -1), Err(BindingMismatch));
                assert!(g.state == state);
            }
        }
        Ok(())
    }

    #[test]
    fn terminal_priority_precedes_missing_authority_clock_and_policy() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let live = Live {
                state,
                quarantined: true,
                policy: Policy {
                    max_rdns: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.admit(request(""), live, None, i64::MAX), Err(reason));
            assert_eq!(g.observe(BIND, State::Active), Err(reason));
            assert_eq!(g.admit(request(""), LIVE, None, 0), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn direct_owner_checks_precede_quarantine_limits_and_time() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        let invalid = Policy {
            max_rdns: 0,
            ..POLICY
        };
        for actor in [
            Actor { id: 0, ..USER },
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
            Actor {
                generation: Generation(0),
                ..USER
            },
            Actor {
                generation: Generation(4),
                ..USER
            },
        ] {
            assert!(matches!(Guard::bind(BIND, actor, invalid), Err(Forbidden)));
        }
        for quarantined in [true, false] {
            let live = Live {
                quarantined,
                policy: invalid,
                ..LIVE
            };
            for actor in [
                None,
                Some(Actor { id: 42, ..USER }),
                Some(Actor {
                    direct: false,
                    ..USER
                }),
                Some(Actor {
                    generation: Generation(4),
                    ..USER
                }),
            ] {
                assert_eq!(g.admit_as(request(""), live, || actor, -1), Err(Forbidden));
            }
        }
        let live = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(request("cn=a"), live, || Some(USER), 1),
            Err(Quarantined)
        );
        run(&mut g, "cn=a", POLICY, 1)
    }

    #[test]
    fn security_permissions_match_the_complete_catalog() {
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
    }

    #[test]
    fn admin_mode_requires_one_unconfined_tenant_role_and_exact_sod() -> Result<(), Denial> {
        let permissions = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        let security = BTreeSet::from(["security".into()]);
        let valid = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        let as_admin = |admin| Actor {
            admin: Some(admin),
            ..USER
        };
        let mut g = Guard::bind(BIND, as_admin(valid), POLICY)?;
        let mut plain = Guard::bind(BIND, USER, POLICY)?;
        let live = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            plain.admit_as(request(""), live, || Some(as_admin(valid)), 1),
            Err(Forbidden)
        );
        assert_eq!(
            g.admit_as(request(""), live, || Some(USER), 1),
            Err(Forbidden)
        );
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        let no_write = BTreeSet::from(["users.read".into()]);
        let impersonate = BTreeSet::from([WRITE.into(), "users.impersonate".into()]);
        let unrelated = BTreeSet::from([WRITE.into(), "users.delete".into()]);
        for bad in [
            Admin { id: 42, ..valid },
            Admin {
                generation: Generation(4),
                ..valid
            },
            Admin {
                admin_scope: None,
                ..valid
            },
            Admin {
                admin_scope: Some(8),
                ..valid
            },
            Admin { roles: 0, ..valid },
            Admin { roles: 2, ..valid },
            Admin {
                unconfined: false,
                ..valid
            },
            Admin {
                global: true,
                ..valid
            },
            Admin {
                classes: None,
                ..valid
            },
            Admin {
                classes: Some(&wrong),
                ..valid
            },
            Admin {
                classes: Some(&mixed),
                ..valid
            },
            Admin {
                permissions: &no_write,
                ..valid
            },
            Admin {
                permissions: &impersonate,
                ..valid
            },
            Admin {
                permissions: &unrelated,
                ..valid
            },
        ] {
            assert_eq!(
                g.admit_as(request(""), live, || Some(as_admin(bad)), -1),
                Err(Forbidden)
            );
        }
        g.admit_as(request("uid=x"), LIVE, || Some(as_admin(valid)), 1)
    }

    #[test]
    fn diagnostics_only_contain_categories() -> Result<(), Denial> {
        let mut g = Guard::bind(BIND, USER, POLICY)?;
        let result = run(&mut g, r"cn=private\00hidden,ou=example", POLICY, 1);
        assert_eq!(format!("{result:?}"), "Err(InvalidDn(InvalidText))");
        assert_eq!(
            format!("{:?}", run(&mut g, "cn=private", POLICY, 1)),
            "Ok(())"
        );
        Ok(())
    }
}
