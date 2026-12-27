//! Scope and audience checks for OAuth token exchange and refresh. Construct
//! once from the verified source grant, never from the requested token. The
//! issuer authenticates the client, verifies token validity and rotation,
//! and supplies fresh authority evidence. Route permissions remain separate.
//!
//! Serialize checks and observations per grant. Persist terminal state and
//! clock continuity across restarts. A derived token has its own narrower
//! grant for subsequent exchanges. Never fall back to the original scopes.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
pub use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
pub use crate::session_step_up_guard::SessionStatus;
use setjoin_contracts::ids::Generation;
use std::collections::{BTreeSet, HashSet};

const MAX_CLIENT_BYTES: usize = 128;
const MAX_AUDIENCE_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal classifications only. Return a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    InvalidAudience,
    InvalidScope,
    ScopeEscalation,
    Capacity,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

impl Binding<'_> {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.user_id <= 0
            || self.generation == Generation(0)
            || !(1..=MAX_CLIENT_BYTES).contains(&self.client_id.len())
            || !self
                .client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn require_direct_user(self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != self.user_id
            || user.generation() == Generation(0)
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_scopes: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_scopes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Current grant authority, independent of the request. Map unavailable
/// eligibility evidence to Ineligible.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub status: SessionStatus,
    pub policy: Policy,
    /// Required for requested scopes naming governed admin permissions.
    pub admin: Option<&'a AdminPrincipal>,
}

impl Live<'_> {
    fn require_scope(self, user: &UserPrincipal, scope: &str) -> Result<(), Denial> {
        let allowed = perm_sod_classes(scope);
        if allowed.is_empty() {
            // The unclassifiable users.impersonate permission is rejected
            // when parsing either set. Other application scopes need no RBAC here.
            return Ok(());
        }
        let admin = self.admin.ok_or(Denial::Ineligible)?;
        let admin_scope = admin.enforced_domain_scope();
        if admin.actor() != user.user()
            || admin.generation() != user.generation()
            || admin_scope.is_some_and(|id| id != self.binding.tenant_id)
            || !admin.is_unconfined()
            || admin.role_group_ids().is_empty()
            || admin.refused_for_scope(&[scope])
            || !admin.has_permission(scope)
        {
            return Err(Denial::Ineligible);
        }
        require_privilege(
            allowed,
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            admin_scope.is_some() && admin.role_group_ids().len() == 1,
            || admin.global_any(&[scope]),
        )
    }
}

/// Resolve the binding from the verified credential and authenticated client.
/// Supply the entire proposed audience list and scope tokens, preserving empty
/// and repeated entries. Do not trim, deduplicate or select one audience.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub audiences: &'a [&'a str],
    pub requested_scopes: &'a [&'a str],
}

pub struct OAuthScopeNarrowGuard<'a> {
    binding: Binding<'a>,
    audience: &'a str,
    granted: HashSet<&'a str>,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> OAuthScopeNarrowGuard<'a> {
    /// The source grant must have exactly one audience. The issuance ceiling
    /// bounds the original grant and all subsequent live policies.
    pub fn new(
        binding: Binding<'a>,
        audiences: &[&'a str],
        granted_scopes: &[&'a str],
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        binding.validate()?;
        ceiling.validate(MAX_SCOPES)?;
        let &[audience] = audiences else {
            return Err(Denial::InvalidAudience);
        };
        if !valid_audience(audience) {
            return Err(Denial::InvalidAudience);
        }
        let granted = scope_set(granted_scopes, ceiling.max_scopes)?;
        Ok(Self {
            binding,
            audience,
            granted,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record trusted retirement even when the clock or principal is unavailable.
    /// A stale active snapshot cannot reopen this binding.
    pub fn observe(&mut self, binding: Binding<'_>, status: SessionStatus) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            SessionStatus::ActiveDirectUser => return Ok(()),
            SessionStatus::Ineligible => return Err(Denial::Ineligible),
            SessionStatus::Revoked => Denial::Revoked,
            SessionStatus::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Authorize precisely the proposed token. A tighter live limit applies to
    /// the output set. Only successful checks advance the Unix-second clock.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.binding.require_direct_user(user)?;
        live.policy.validate(self.ceiling.max_scopes)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if request.audiences != [self.audience] {
            return Err(Denial::InvalidAudience);
        }
        if request.requested_scopes.len() > self.granted.len() {
            return Err(Denial::ScopeEscalation);
        }
        let requested = scope_set(request.requested_scopes, live.policy.max_scopes)?;
        if !requested.is_subset(&self.granted) {
            return Err(Denial::ScopeEscalation);
        }
        for scope in requested {
            live.require_scope(user, scope)?;
        }
        self.last_now = now;
        Ok(())
    }
}

// Only one unrestricted domain role can prove its entire permission union.
// Shared permissions still need exactly one active, permitted SoD class.
fn require_privilege(
    allowed: &[&str],
    enforced: Option<&BTreeSet<String>>,
    single_domain: bool,
    global: impl FnOnce() -> bool,
) -> Result<(), Denial> {
    if enforced.is_none()
        || enforced
            .is_some_and(|c| c.len() != 1 || !allowed.iter().any(|&expected| c.contains(expected)))
        || (!single_domain && !global())
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

// Use the same case-sensitive vocabulary as scope_token_binding_guard.
fn scope_set<'a>(scopes: &[&'a str], limit: usize) -> Result<HashSet<&'a str>, Denial> {
    if !(1..=limit).contains(&scopes.len()) {
        return Err(Denial::InvalidScope);
    }
    let mut set = HashSet::new();
    set.try_reserve(scopes.len())
        .map_err(|_| Denial::Capacity)?;
    for &scope in scopes {
        if !(1..=MAX_SCOPE_BYTES).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || scope == "users.impersonate"
            || !set.insert(scope)
        {
            return Err(Denial::InvalidScope);
        }
    }
    Ok(set)
}

// Local resource names or canonical HTTPS identifiers. Parsing validates
// configuration only. The actual audience comparison always uses raw bytes.
fn valid_audience(raw: &str) -> bool {
    if !(1..=MAX_AUDIENCE_BYTES).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    if !raw.starts_with("https://") {
        return match url::Host::parse(raw) {
            Ok(url::Host::Ipv4(_)) => raw.parse::<std::net::Ipv4Addr>().is_ok(),
            Ok(url::Host::Domain(_)) => raw.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }),
            _ => false,
        };
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    (url.as_str() == raw || (url.path() == "/" && url.as_str().strip_suffix('/') == Some(raw)))
        && url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0)
        && url.query().is_none()
        && url.fragment().is_none()
        && !url.path().contains("//")
        && url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
        && match url::Host::parse(host) {
            Ok(url::Host::Domain(name)) => {
                name == host
                    && host.len() <= 253
                    && host.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            }
            Ok(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
            Err(_) => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use Denial::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        user_id: 23,
        client_id: "client-A",
        generation: Generation(4),
    };
    const POLICY: Policy = Policy { max_scopes: 3 };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        status: SessionStatus::ActiveDirectUser,
        policy: POLICY,
        admin: None,
    };
    const AUD: &str = "https://resource.example/api";
    const GRANTED: &[&str] = &["mail.read", "drive:read", "mail.send"];
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        audiences: &[AUD],
        requested_scopes: &["mail.read"],
    };

    fn guard() -> OAuthScopeNarrowGuard<'static> {
        OAuthScopeNarrowGuard::new(BINDING, &[AUD], GRANTED, POLICY).unwrap()
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn user() -> UserPrincipal {
        principal(23, Some(7), 4, false, None)
    }

    #[test]
    fn accepts_equality_and_reordering_but_never_substitution_or_expansion() {
        let mut g = guard();
        let check = |requested_scopes| Request {
            requested_scopes,
            ..REQUEST
        };
        for scopes in [
            GRANTED,
            &["mail.send", "mail.read", "drive:read"],
            &["drive:read", "mail.send"],
            &["mail.read"],
        ] {
            assert_eq!(g.check(LIVE, &user(), check(scopes), 0), Ok(()));
        }
        let escalations: &[&[&str]] = &[
            &["mail"],
            &["Mail.read"],
            &["mail.read.extra"],
            &["mail.read", "mail.send", "drive:write"],
            &["mail.read", "mail.send", "drive:read", "drive:write"],
        ];
        for &scopes in escalations {
            assert_eq!(
                g.check(LIVE, &user(), check(scopes), 99),
                Err(ScopeEscalation)
            );
        }
        assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn governed_scopes_require_live_permission_class_and_role_reach() {
        let grant = &["mail.read", "users.read", "audit.read"];
        let mut g = OAuthScopeNarrowGuard::new(BINDING, &[AUD], grant, POLICY).unwrap();
        let request = Request {
            requested_scopes: grant,
            ..REQUEST
        };
        assert_eq!(g.check(LIVE, &user(), request, 9), Err(Ineligible));
        assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));

        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["audit".to_owned(), "system".to_owned()]);
        let classes = perm_sod_classes("audit.read");
        for enforced in [None, Some(&BTreeSet::new()), Some(&mixed)] {
            assert_eq!(
                require_privilege(classes, enforced, true, || true),
                Err(Ineligible)
            );
        }
        for permission in ["users.create", "audit.read.more", "users.impersonate"] {
            assert_eq!(
                require_privilege(perm_sod_classes(permission), Some(&audit), true, || true),
                Err(Ineligible)
            );
        }
        assert_eq!(
            require_privilege(classes, Some(&audit), false, || false),
            Err(Ineligible)
        );
        assert_eq!(
            require_privilege(classes, Some(&audit), false, || true),
            Ok(())
        );
        assert_eq!(
            require_privilege(perm_sod_classes("users.read"), Some(&audit), true, || false),
            Ok(())
        );
    }

    #[test]
    fn rejects_malformed_scopes_on_both_sides_before_deduplication() {
        let long = "a".repeat(MAX_SCOPE_BYTES + 1);
        let mut g = guard();
        let mut invalid = |scopes: &[&str]| {
            assert!(matches!(
                OAuthScopeNarrowGuard::new(BINDING, &[AUD], scopes, POLICY),
                Err(InvalidScope)
            ));
            let request = Request {
                requested_scopes: scopes,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &user(), request, 9), Err(InvalidScope));
        };
        invalid(&[]);
        invalid(&["mail.read", "mail.send", "mail.read"]);
        for scope in [
            "",
            "*",
            "mail.*",
            "*read",
            "ma*il",
            "mail read",
            "mail,read",
            "mail\tread",
            "users.impersonate",
            "a\0",
            "a\u{c}",
            "a\u{7f}",
            "a\u{85}",
            "a\u{a0}",
            "a\u{034f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{fe0f}",
            "a\u{e0100}",
            &long,
        ] {
            invalid(&["mail.read", scope]);
        }
        assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn accepts_exact_size_limits_and_rejects_out_of_range_policy() {
        let policy = Policy {
            max_scopes: MAX_SCOPES,
        };
        let names: Vec<_> = (0..MAX_SCOPES)
            .map(|i| format!("{i:0width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let mut scopes: Vec<_> = names.iter().map(String::as_str).collect();
        let mut g = OAuthScopeNarrowGuard::new(BINDING, &[AUD], &scopes, policy).unwrap();
        let request = Request {
            requested_scopes: &scopes,
            ..REQUEST
        };
        assert_eq!(
            g.check(Live { policy, ..LIVE }, &user(), request, 1),
            Ok(())
        );
        scopes.push("extra");
        assert!(matches!(
            OAuthScopeNarrowGuard::new(BINDING, &[AUD], &scopes, policy),
            Err(InvalidScope)
        ));
        for max_scopes in [0, MAX_SCOPES + 1, usize::MAX] {
            assert!(matches!(
                OAuthScopeNarrowGuard::new(BINDING, &[AUD], GRANTED, Policy { max_scopes }),
                Err(InvalidPolicy)
            ));
        }
        let one = Policy { max_scopes: 1 };
        assert!(matches!(
            OAuthScopeNarrowGuard::new(BINDING, &[AUD], GRANTED, one),
            Err(InvalidScope)
        ));
        let live = Live {
            policy: one,
            ..LIVE
        };
        let full = Request {
            requested_scopes: GRANTED,
            ..REQUEST
        };
        let mut g = guard();
        assert_eq!(g.check(live, &user(), full, 10), Err(InvalidScope));
        assert_eq!(g.check(live, &user(), REQUEST, 1), Ok(()));
    }

    #[test]
    fn pins_one_exact_audience_without_url_repairs() {
        let mut g = guard();
        let invalid: &[&[&str]] = &[&[], &[AUD, AUD], &[AUD, "other"], &["other", AUD]];
        for &audiences in invalid {
            assert!(matches!(
                OAuthScopeNarrowGuard::new(BINDING, audiences, GRANTED, POLICY),
                Err(InvalidAudience)
            ));
            let request = Request {
                audiences,
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &user(), request, 9), Err(InvalidAudience));
        }
        for bad in [
            "",
            "*",
            "api,other",
            "api other",
            "a\u{fe00}",
            "127.1",
            "0x7f000001",
            "https://*.example",
            "https://127.1",
            "https://0177.0.0.1",
            "https://resource.example/a/../api",
            "https://resource.example/%61pi",
            "https://resource.example/api?aud=other",
            "https://user@resource.example/api",
            &"a".repeat(MAX_AUDIENCE_BYTES + 1),
        ] {
            assert!(matches!(
                OAuthScopeNarrowGuard::new(BINDING, &[bad], GRANTED, POLICY),
                Err(InvalidAudience)
            ));
        }
        for other in [
            "mail",
            "https://resource.example/API",
            "https://resource.example/api/",
        ] {
            let request = Request {
                audiences: &[other],
                ..REQUEST
            };
            assert_eq!(g.check(LIVE, &user(), request, 9), Err(InvalidAudience));
        }
        for pin in ["mail", "https://resource.example", "https://192.0.2.1/api"] {
            let mut local = OAuthScopeNarrowGuard::new(BINDING, &[pin], GRANTED, POLICY).unwrap();
            let request = Request {
                audiences: &[pin],
                ..REQUEST
            };
            assert_eq!(local.check(LIVE, &user(), request, 0), Ok(()));
        }
        assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn binding_is_checked_before_reading_or_setting_a_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                client_id: "",
                ..BINDING
            },
            Binding {
                client_id: "app\u{115f}",
                ..BINDING
            },
            Binding {
                client_id: &"a".repeat(MAX_CLIENT_BYTES + 1),
                ..BINDING
            },
        ] {
            assert!(matches!(
                OAuthScopeNarrowGuard::new(binding, &[AUD], GRANTED, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 24,
                ..BINDING
            },
            Binding {
                client_id: "client-a",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let live = Live {
                binding,
                status: SessionStatus::Revoked,
                ..LIVE
            };
            assert_eq!(g.check(live, &user(), REQUEST, -1), Err(WrongBinding));
            let request = Request { binding, ..REQUEST };
            assert_eq!(g.check(LIVE, &user(), request, 9), Err(WrongBinding));
            assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));
            assert_eq!(
                g.observe(BINDING, SessionStatus::Compromised),
                Err(Compromised)
            );
            assert_eq!(
                g.observe(binding, SessionStatus::Ineligible),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn requires_the_current_direct_user_in_the_sealed_domain() {
        let mut g = guard();
        for bad in [
            principal(24, Some(7), 4, false, None),
            principal(23, None, 4, false, None),
            principal(23, Some(8), 4, false, None),
            principal(23, Some(7), 0, false, None),
            principal(23, Some(7), 5, false, None),
            principal(23, Some(7), 4, true, None),
            principal(23, Some(7), 4, false, Some(ActorId::new(99).unwrap())),
            user().with_agent_grant_id(Some("agent".into())),
        ] {
            assert_eq!(g.check(LIVE, &bad, REQUEST, 9), Err(Ineligible));
        }
        assert_eq!(
            g.observe(BINDING, SessionStatus::Ineligible),
            Err(Ineligible)
        );
        assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn matching_terminal_evidence_survives_invalid_inputs_and_stale_snapshots() {
        for (status, reason) in [
            (SessionStatus::Revoked, Revoked),
            (SessionStatus::Compromised, Compromised),
        ] {
            let mut g = guard();
            let live = Live {
                status,
                policy: Policy { max_scopes: 0 },
                ..LIVE
            };
            let bad = user().with_agent_grant_id(Some("agent".into()));
            let request = Request {
                binding: Binding {
                    client_id: "wrong",
                    ..BINDING
                },
                audiences: &[],
                ..REQUEST
            };
            assert_eq!(g.check(live, &bad, request, i64::MAX), Err(reason));
            assert_eq!(g.observe(BINDING, SessionStatus::Ineligible), Err(reason));
            assert_eq!(g.check(LIVE, &user(), REQUEST, -1), Err(reason));
            assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Err(reason));
            let mut g = guard();
            assert_eq!(g.observe(BINDING, status), Err(reason));
            assert_eq!(g.check(LIVE, &user(), REQUEST, 0), Err(reason));
        }
    }

    #[test]
    fn invalid_clock_or_policy_cannot_advance_the_watermark() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, &user(), REQUEST, 10), Ok(()));
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(LIVE, &user(), REQUEST, now), Err(InvalidTime));
        }
        for max_scopes in [0, POLICY.max_scopes + 1, usize::MAX] {
            let live = Live {
                policy: Policy { max_scopes },
                ..LIVE
            };
            assert_eq!(g.check(live, &user(), REQUEST, 99), Err(InvalidPolicy));
        }
        assert_eq!(g.check(LIVE, &user(), REQUEST, 10), Ok(()));
        assert_eq!(g.check(LIVE, &user(), REQUEST, 11), Ok(()));
        assert_eq!(g.check(LIVE, &user(), REQUEST, 10), Err(InvalidTime));
    }
}
