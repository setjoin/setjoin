//! Admission for one immutable OAuth registration and delegated consent.
//! Serialize checks and authority events through the same guard. Fan app
//! events out to all its consents and restore durable revocations on restart.
//! Change generations on replacement, including any scope or redirect change.
//! Only the request is client input. The caller verifies the OAuth ceremony,
//! client identity, callback ownership and absence of forwarding at the endpoint.
//! No tokens, client secrets or contact details are needed here.
#![forbid(unsafe_code)]

use crate::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_CLIENT_BYTES: usize = 128;
const MAX_REDIRECT_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_TTL_SECS: i64 = 90 * 86_400;

/// Fixed catalog. A privileged scope requires the same named live permission
/// and, when separation of duties is enabled, precisely the indicated class.
const SCOPES: &[(&str, Option<&str>)] = &[
    ("mail.read", None),
    ("mail.send", None),
    ("calendar.read", None),
    ("drive.read", None),
    ("users.read", Some("system")),
    ("access.policy_read", Some("security")),
    ("audit.read", Some("audit")),
    ("audit.export", Some("audit")),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AppBinding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConsentBinding<'a> {
    pub app: AppBinding<'a>,
    pub subject: ActorId,
    pub subject_generation: Generation,
    pub consent_id: i64,
    pub generation: Generation,
}

impl ConsentBinding<'_> {
    fn validate(self) -> Result<(), Denied> {
        if self.app.tenant_id <= 0
            || self.app.generation == Generation(0)
            || self.subject_generation == Generation(0)
            || self.consent_id <= 0
            || self.generation == Generation(0)
            || !(1..=MAX_CLIENT_BYTES).contains(&self.app.client_id.len())
            || !self
                .app
                .client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Denied);
        }
        Ok(())
    }
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denied> {
    if tenant_id <= 0
        || user.domain_id() != Some(tenant_id)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denied);
    }
    Ok(())
}

fn scope_class(scope: &str) -> Result<Option<&'static str>, Denied> {
    SCOPES
        .iter()
        .find(|(name, _)| *name == scope)
        .map(|(_, class)| *class)
        .ok_or(Denied)
}

fn validate_scopes(mut scopes: &[&str]) -> Result<(), Denied> {
    if !(1..=SCOPES.len()).contains(&scopes.len()) {
        return Err(Denied);
    }
    while let Some((scope, rest)) = scopes.split_first() {
        scope_class(scope)?;
        if rest.contains(scope) {
            return Err(Denied);
        }
        scopes = rest;
    }
    Ok(())
}

/// Canonical HTTPS DNS callbacks with a fixed, unescaped path. Disallow
/// query-based forwarding, encoded separators and URL parser repairs. The
/// request must later match these original bytes exactly.
fn validate_redirect(raw: &str) -> Result<(), Denied> {
    if raw.len() > MAX_REDIRECT_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denied);
    }
    let url = url::Url::parse(raw).map_err(|_| Denied)?;
    let host = url.host_str().ok_or(Denied)?;
    if url.scheme() != "https"
        || raw != url.as_str()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.port() == Some(0)
        || !matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
        || host.len() > 253
        || !host.contains('.')
        || host.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || url.path().contains("//")
        || !url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    {
        return Err(Denied);
    }
    Ok(())
}

/// Affirmative admin decision for the exact grant and privileged scopes.
/// Supply only while this approval is still live. A user's own admin status
/// never implies consent.
pub struct AdminConsent<'a> {
    binding: ConsentBinding<'a>,
    scopes: &'a [&'a str],
}

// The union of several roles can include OU-only permissions. Only a
// single unconfined domain role proves its whole union.
fn require_privilege(
    scope: &str,
    single_domain: bool,
    enforced_classes: Option<&BTreeSet<String>>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denied> {
    let class = scope_class(scope)?.ok_or(Denied)?;
    if enforced_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains(class))
        || (!single_domain && !global_any(&[scope]))
    {
        return Err(Denied);
    }
    Ok(())
}

impl<'a> AdminConsent<'a> {
    pub fn approve(
        binding: ConsentBinding<'a>,
        scopes: &'a [&'a str],
        user: &'a UserPrincipal,
        admin: &'a AdminPrincipal,
    ) -> Result<Self, Denied> {
        binding.validate()?;
        require_direct_user(user, binding.app.tenant_id)?;
        if (user.user(), user.generation()) != (admin.actor(), admin.generation())
            || admin
                .enforced_domain_scope()
                .is_some_and(|id| id != binding.app.tenant_id)
            || !admin.is_unconfined()
        {
            return Err(Denied);
        }
        validate_scopes(scopes)?;
        let single_domain =
            admin.enforced_domain_scope().is_some() && admin.role_group_ids().len() == 1;
        for scope in scopes {
            if admin.refused_for_scope(&[scope]) || !admin.has_permission(scope) {
                return Err(Denied);
            }
            require_privilege(
                scope,
                single_domain,
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                |wanted| admin.global_any(wanted),
            )?;
        }
        Ok(Self { binding, scopes })
    }
}

#[derive(Clone, Copy)]
pub enum Status<B> {
    Active(B),
    Suspended(B),
    Revoked(B),
    Unavailable,
}

impl<B: PartialEq> Status<B> {
    fn terminal_for(&self, expected: &B) -> bool {
        matches!(self, Self::Suspended(b) | Self::Revoked(b) if b == expected)
    }
}

/// Fresh authority projections. The ceiling is the intersection of current
/// tenant policy, app registration and the subject's delegable permissions.
pub struct Live<'a> {
    pub app: Status<AppBinding<'a>>,
    pub consent: Status<ConsentBinding<'a>>,
    pub allowed_scopes: &'a [&'a str],
    pub admin_consent: Option<&'a AdminConsent<'a>>,
}

pub struct Request<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub scopes: &'a [&'a str],
}

pub struct DelegatedConsentScopeGuard<'a> {
    binding: ConsentBinding<'a>,
    redirect_uri: &'a str,
    granted_scopes: &'a [&'a str],
    last_seen: i64,
    expires_at: i64,
    terminal: bool,
}

impl<'a> DelegatedConsentScopeGuard<'a> {
    /// Use trusted registration and consent records. Times are Unix seconds.
    /// Registration is an upper bound, never an implicit grant.
    pub fn new(
        binding: ConsentBinding<'a>,
        registered_redirect_uri: &'a str,
        registered_scopes: &[&str],
        granted_scopes: &'a [&'a str],
        issued_at: i64,
        ttl_secs: i64,
    ) -> Result<Self, Denied> {
        binding.validate()?;
        if issued_at < 0 || !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denied);
        }
        let expires_at = issued_at.checked_add(ttl_secs).ok_or(Denied)?;
        if expires_at > MAX_UNIX_SECONDS {
            return Err(Denied);
        }
        validate_scopes(registered_scopes)?;
        validate_scopes(granted_scopes)?;
        if !granted_scopes.iter().all(|s| registered_scopes.contains(s)) {
            return Err(Denied);
        }
        validate_redirect(registered_redirect_uri)?;
        Ok(Self {
            binding,
            redirect_uri: registered_redirect_uri,
            granted_scopes,
            last_seen: issued_at,
            expires_at,
            terminal: false,
        })
    }

    /// A matching terminal event is sufficient on its own, even if the
    /// other lookup failed. No clock, policy or user proof is required.
    pub fn observe(
        &mut self,
        app: Status<AppBinding<'_>>,
        consent: Status<ConsentBinding<'_>>,
    ) -> Result<(), Denied> {
        if self.terminal {
            return Err(Denied);
        }
        if app.terminal_for(&self.binding.app) || consent.terminal_for(&self.binding) {
            self.terminal = true;
            return Err(Denied);
        }
        if !matches!(app, Status::Active(b) if b == self.binding.app)
            || !matches!(consent, Status::Active(b) if b == self.binding)
        {
            return Err(Denied);
        }
        Ok(())
    }

    /// Authorize all requested scopes or none. Recheck the complete grant
    /// so a narrower request cannot mask a withdrawn permission.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        self.observe(live.app, live.consent)?;
        require_direct_user(user, self.binding.app.tenant_id)?;
        // last_seen starts at the nonnegative issue time.
        if user.user() != self.binding.subject
            || user.generation() != self.binding.subject_generation
            || !(self.last_seen..=MAX_UNIX_SECONDS).contains(&now)
            || request.client_id != self.binding.app.client_id
            || request.redirect_uri != self.redirect_uri
        {
            return Err(Denied);
        }
        validate_scopes(live.allowed_scopes)?;
        validate_scopes(request.scopes)?;
        for scope in self.granted_scopes {
            if !live.allowed_scopes.contains(scope)
                || (scope_class(scope)?.is_some()
                    && !live.admin_consent.is_some_and(|approval| {
                        approval.binding == self.binding && approval.scopes.contains(scope)
                    }))
            {
                return Err(Denied);
            }
        }
        if !request
            .scopes
            .iter()
            .all(|s| self.granted_scopes.contains(s))
        {
            return Err(Denied);
        }
        if now >= self.expires_at {
            self.terminal = true;
            return Err(Denied);
        }
        self.last_seen = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{groups::GroupMembership, principals::AuditMeta};
    use Status::{Active, Revoked, Suspended, Unavailable};

    const APP: AppBinding<'static> = AppBinding {
        tenant_id: 7,
        client_id: "client-A",
        generation: Generation(2),
    };
    const CALLBACK: &str = "https://client.example/oauth/callback";
    const READ: &[&str] = &["mail.read"];
    const MAIL: &[&str] = &["mail.read", "mail.send"];

    fn binding() -> ConsentBinding<'static> {
        ConsentBinding {
            app: APP,
            subject: ActorId::new(8).unwrap(),
            subject_generation: Generation(3),
            consent_id: 4,
            generation: Generation(5),
        }
    }

    fn user() -> UserPrincipal {
        principal(binding(), false, Some(7), None)
    }

    fn principal(
        b: ConsentBinding<'_>,
        guest: bool,
        domain: Option<i64>,
        impersonator: Option<ActorId>,
    ) -> UserPrincipal {
        UserPrincipal::new(
            b.subject,
            guest,
            domain,
            GroupMembership::default().into(),
            BTreeSet::new(),
            b.subject_generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    fn guard() -> DelegatedConsentScopeGuard<'static> {
        DelegatedConsentScopeGuard::new(binding(), CALLBACK, MAIL, READ, 100, 60).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            app: Active(APP),
            consent: Active(binding()),
            allowed_scopes: MAIL,
            admin_consent: None,
        }
    }

    fn request() -> Request<'static> {
        Request {
            client_id: APP.client_id,
            redirect_uri: CALLBACK,
            scopes: READ,
        }
    }

    fn with_scopes<'a>(scopes: &'a [&'a str]) -> Request<'a> {
        Request {
            scopes,
            ..request()
        }
    }

    #[test]
    fn only_the_bound_direct_principal_in_the_sealed_domain_is_eligible() {
        let b = binding();
        let mut g = guard();
        for invalid in [
            principal(b, true, Some(7), None),
            principal(b, false, None, None),
            principal(b, false, Some(9), None),
            principal(b, false, Some(7), Some(b.subject)),
            user().with_agent_grant_id(Some(String::new())),
            principal(
                ConsentBinding {
                    subject: ActorId::new(9).unwrap(),
                    ..b
                },
                false,
                Some(7),
                None,
            ),
            principal(
                ConsentBinding {
                    subject_generation: Generation(0),
                    ..b
                },
                false,
                Some(7),
                None,
            ),
            principal(
                ConsentBinding {
                    subject_generation: Generation(4),
                    ..b
                },
                false,
                Some(7),
                None,
            ),
        ] {
            assert_eq!(g.authorize(&invalid, live(), request(), 160), Err(Denied));
        }
        assert_eq!(g.authorize(&user(), live(), request(), 100), Ok(()));
    }

    #[test]
    fn reject_invalid_identity_and_generation_before_constructing_state() {
        let b = binding();
        for invalid in [
            ConsentBinding {
                app: AppBinding {
                    tenant_id: 0,
                    ..APP
                },
                ..b
            },
            ConsentBinding {
                app: AppBinding {
                    generation: Generation(0),
                    ..APP
                },
                ..b
            },
            ConsentBinding {
                subject_generation: Generation(0),
                ..b
            },
            ConsentBinding {
                consent_id: -1,
                ..b
            },
            ConsentBinding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(DelegatedConsentScopeGuard::new(invalid, CALLBACK, MAIL, READ, 0, 1).is_err());
        }
        let long = "a".repeat(MAX_CLIENT_BYTES + 1);
        for client_id in ["", "*", "a b", "a\n", "a\u{115f}", "a\u{e0100}", &long] {
            let invalid = ConsentBinding {
                app: AppBinding { client_id, ..APP },
                ..b
            };
            assert!(DelegatedConsentScopeGuard::new(invalid, CALLBACK, MAIL, READ, 0, 1).is_err());
        }
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn registration_grant_and_live_policy_are_independent_ceilings() {
        assert!(DelegatedConsentScopeGuard::new(binding(), CALLBACK, READ, MAIL, 0, 1).is_err());
        let mut g =
            DelegatedConsentScopeGuard::new(binding(), CALLBACK, MAIL, MAIL, 100, 60).unwrap();
        let narrowed = Live {
            allowed_scopes: READ,
            ..live()
        };
        assert_eq!(g.authorize(&user(), narrowed, request(), 150), Err(Denied));
        assert_eq!(g.authorize(&user(), live(), request(), 100), Ok(()));
        let both = with_scopes(&["mail.send", "mail.read"]);
        assert_eq!(g.authorize(&user(), live(), both, 100), Ok(()));
        assert_eq!(
            guard().authorize(&user(), live(), with_scopes(MAIL), 100),
            Err(Denied)
        );
    }

    #[test]
    fn no_unknown_duplicate_or_glob_at_any_boundary() {
        let oversized = ["mail.read"; SCOPES.len() + 1];
        let cases: &[&[&str]] = &[
            &[],
            &[""],
            &["*"],
            &["mail.*"],
            &["mail.read", "unknown"],
            &["mail.read", "mail.read"],
            &["Mail.read"],
            &["mail.read "],
            &["mail.read mail.send"],
            &["mail.\u{fe00}read"],
            &oversized,
        ];
        for &scopes in cases {
            assert!(
                DelegatedConsentScopeGuard::new(binding(), CALLBACK, scopes, READ, 0, 1).is_err()
            );
            assert!(
                DelegatedConsentScopeGuard::new(binding(), CALLBACK, MAIL, scopes, 0, 1).is_err()
            );
            let policy = Live {
                allowed_scopes: scopes,
                ..live()
            };
            assert_eq!(
                guard().authorize(&user(), policy, request(), 100),
                Err(Denied)
            );
            assert_eq!(
                guard().authorize(&user(), live(), with_scopes(scopes), 100),
                Err(Denied)
            );
        }
    }

    #[test]
    fn privileged_consent_covers_exact_scopes_and_binding_even_on_narrow_requests() {
        let scopes = &["mail.read", "audit.export"];
        let mut g =
            DelegatedConsentScopeGuard::new(binding(), CALLBACK, scopes, scopes, 100, 60).unwrap();
        let approve = |binding, scopes| AdminConsent { binding, scopes };
        let valid = approve(binding(), &["audit.export"]);
        let other = approve(
            ConsentBinding {
                generation: Generation(6),
                ..binding()
            },
            &["audit.export"],
        );
        let partial = approve(binding(), &["audit.read"]);
        for admin_consent in [None, Some(&other), Some(&partial)] {
            let authority = || Live {
                allowed_scopes: scopes,
                admin_consent,
                ..live()
            };
            assert_eq!(
                g.authorize(&user(), authority(), request(), 150),
                Err(Denied)
            );
            assert_eq!(
                g.authorize(&user(), authority(), with_scopes(scopes), 150),
                Err(Denied)
            );
        }
        let authority = Live {
            allowed_scopes: scopes,
            admin_consent: Some(&valid),
            ..live()
        };
        assert_eq!(
            g.authorize(&user(), authority, with_scopes(scopes), 100),
            Ok(())
        );
    }

    #[test]
    fn exact_sod_class_and_unrestricted_assignment_are_both_required() {
        for (scope, class) in [
            ("audit.read", "audit"),
            ("audit.export", "audit"),
            ("users.read", "system"),
            ("access.policy_read", "security"),
        ] {
            let classes = BTreeSet::from([class.to_owned()]);
            assert_eq!(
                require_privilege(scope, false, Some(&classes), |wanted| wanted == [scope]),
                Ok(())
            );
            assert_eq!(
                require_privilege(scope, false, Some(&classes), |_| false),
                Err(Denied)
            );
            for invalid in [
                BTreeSet::new(),
                BTreeSet::from([class.to_uppercase()]),
                BTreeSet::from(["audit".into(), "security".into()]),
            ] {
                assert_eq!(
                    require_privilege(scope, false, Some(&invalid), |_| true),
                    Err(Denied)
                );
            }
        }
        assert_eq!(
            require_privilege("users.read", true, None, |_| false),
            Ok(())
        );
        assert_eq!(
            require_privilege("mail.read", false, None, |_| true),
            Err(Denied)
        );
    }

    #[test]
    fn callback_and_client_match_original_bytes_only() {
        let mut g = guard();
        for redirect_uri in [
            "https://client.example/oauth/callback/",
            "https://client.example.evil.example/oauth/callback",
            "https://client.example:443/oauth/callback",
            "https://CLIENT.example/oauth/callback",
            "https://client.example/oauth/Callback",
            "https://client.example/oauth/callback?next=https://other.example/",
            "https://client.example/oauth/%63allback",
            "https://client.example/oauth/callback#",
        ] {
            let changed = Request {
                redirect_uri,
                ..request()
            };
            assert_eq!(g.authorize(&user(), live(), changed, 150), Err(Denied));
        }
        let changed = Request {
            client_id: "client-a",
            ..request()
        };
        assert_eq!(g.authorize(&user(), live(), changed, 150), Err(Denied));
        assert_eq!(g.authorize(&user(), live(), request(), 100), Ok(()));
    }

    #[test]
    fn unsafe_callback_is_invalid_even_if_registered_verbatim() {
        let long = format!("https://client.example/{}", "a".repeat(MAX_REDIRECT_BYTES));
        for bad in [
            "http://client.example/cb",
            "//client.example/cb",
            "https://@client.example/cb",
            "https://user@client.example/cb",
            "https://client.example@other.example/cb",
            "https://client.example/cb#",
            "https://*.example/cb",
            "https://client.example/cb?next=//other.example",
            "https://client.example//other.example/",
            "https://client.example/%2f%2fother.example",
            "https://client.example/../cb",
            "https://client.example\\cb",
            "https://client.example/cb\n",
            "https://client.example/\u{3164}",
            "https://client.example/\u{e0fff}",
            &long,
        ] {
            assert!(DelegatedConsentScopeGuard::new(binding(), bad, MAIL, READ, 0, 1).is_err());
        }
    }

    #[test]
    fn either_terminal_event_latches_without_clock_policy_actor_or_other_record() {
        let other = AppBinding {
            tenant_id: 9,
            ..APP
        };
        let unrelated = ConsentBinding {
            app: other,
            ..binding()
        };
        for (app, consent) in [
            (Revoked(APP), Unavailable),
            (Suspended(APP), Active(binding())),
            (Unavailable, Suspended(binding())),
            (Active(APP), Revoked(binding())),
            (Revoked(other), Suspended(binding())),
            (Suspended(APP), Revoked(unrelated)),
        ] {
            for now in [-1, 99, 150, i64::MAX] {
                let mut g = guard();
                let invalid = Live {
                    app,
                    consent,
                    allowed_scopes: &[],
                    ..live()
                };
                let guest = principal(binding(), true, None, None);
                assert_eq!(g.authorize(&guest, invalid, request(), now), Err(Denied));
                assert_eq!(g.observe(Active(APP), Active(binding())), Err(Denied));
                assert_eq!(g.authorize(&user(), live(), request(), 110), Err(Denied));
            }
        }
    }

    #[test]
    fn unrelated_or_missing_evidence_neither_authorizes_nor_latches() {
        let mut g = guard();
        for other in [
            AppBinding {
                tenant_id: 9,
                ..APP
            },
            AppBinding {
                client_id: "client-B",
                ..APP
            },
            AppBinding {
                generation: Generation(0),
                ..APP
            },
        ] {
            assert_eq!(g.observe(Active(other), Active(binding())), Err(Denied));
            assert_eq!(g.observe(Revoked(other), Active(binding())), Err(Denied));
        }
        for other in [
            ConsentBinding {
                consent_id: 5,
                ..binding()
            },
            ConsentBinding {
                generation: Generation(4),
                ..binding()
            },
            ConsentBinding {
                subject: ActorId::new(9).unwrap(),
                ..binding()
            },
            ConsentBinding {
                subject_generation: Generation(2),
                ..binding()
            },
        ] {
            assert_eq!(g.observe(Active(APP), Active(other)), Err(Denied));
            assert_eq!(g.observe(Active(APP), Suspended(other)), Err(Denied));
        }
        assert_eq!(g.observe(Unavailable, Unavailable), Err(Denied));
        assert_eq!(g.authorize(&user(), live(), request(), 100), Ok(()));
    }

    #[test]
    fn expiry_is_checked_exclusive_and_irreversible() {
        for (start, ttl) in [
            (-1, 1),
            (0, 0),
            (0, MAX_TTL_SECS + 1),
            (i64::MAX, 1),
            (MAX_UNIX_SECONDS, 1),
        ] {
            assert!(
                DelegatedConsentScopeGuard::new(binding(), CALLBACK, MAIL, READ, start, ttl)
                    .is_err()
            );
        }
        let mut g =
            DelegatedConsentScopeGuard::new(binding(), CALLBACK, MAIL, READ, 0, MAX_TTL_SECS)
                .unwrap();
        assert_eq!(g.authorize(&user(), live(), request(), 0), Ok(()));
        let mut g = guard();
        let mut check = |now| g.authorize(&user(), live(), request(), now);
        for bad in [-1, 99, i64::MAX] {
            assert_eq!(check(bad), Err(Denied));
        }
        assert_eq!(check(100), Ok(()));
        assert_eq!(check(159), Ok(()));
        assert_eq!(check(158), Err(Denied));
        assert_eq!(check(160), Err(Denied));
        assert_eq!(check(159), Err(Denied));
    }
}
