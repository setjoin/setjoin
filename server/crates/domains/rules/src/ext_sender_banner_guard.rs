//! Offline inbound warning for one tenant. Install the complete policy and its
//! exceptions together from live principals. Replace it on any authorization or
//! directory change. The caller owns durable policy, audit and clock continuity.
//!
//! Use a stable, dedicated rule ID and the tenant's transport marker key. Apply
//! last to editable decoded alternatives before signing. Any error stops delivery.
#![forbid(unsafe_code)]

use crate::disclaimer_inject_guard as inject;
pub use crate::disclaimer_inject_guard::{Body, Message, Scope, Tenant, Trigger, MAX_BODY_BYTES};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;

const WRITE: &[&str] = &["security.write", "compliance.write"];
/// UTF-8 bytes before escaping. Even sixfold expansion fits the shared codec.
pub const MAX_BANNER_BYTES: usize = 512;
pub const MAX_BYPASSES: usize = MAX_DOMAINS;
pub const MAX_BYPASS_SECONDS: i64 = 30 * 86_400;

#[derive(Clone, Copy)]
pub enum Target<'a> {
    Sender(&'a str),
    Domain(&'a str),
}

#[derive(Clone, Copy)]
pub struct Bypass<'a> {
    pub target: Target<'a>,
    /// Exclusive Unix timestamp in seconds.
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub trigger: Trigger,
    pub text: &'a str,
    /// Complete directory inventory of exact ASCII names, including A-labels.
    pub internal_domains: &'a [&'a str],
    pub bypasses: &'a [Bypass<'a>],
    /// Combined decoded alternatives, including markers and escaped text.
    pub max_body_bytes: usize,
}

/// The transport verifier binds the single resolved From mailbox to this
/// delivery. Supply None for missing, domain-only or uncertain authentication.
#[derive(Clone, Copy)]
pub struct Author<'a> {
    pub scope: Scope,
    pub from: &'a str,
    pub verified_from: Option<&'a str>,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    Internal,
    Bypassed,
    Inserted,
    AlreadyPresent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    InvalidClock,
    InvalidPolicy,
    InvalidSender,
    Capacity,
    Injection(inject::Denial),
}

// Only the sealed principals can populate this private view in production.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.roles == 0
            || !self.unconfined
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn admit<'a>(
        &self,
        settings: Settings<'a>,
        now: i64,
        has_write: impl FnOnce(&[&str], bool) -> bool,
    ) -> Result<Guard<'a>, Denial> {
        let tenant = settings.trigger.tenant_id;
        self.require_direct_user(tenant)?;
        let horizon = horizon(now)?;
        if settings.trigger.rule_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        // An unrelated unrestricted role cannot lift an OU-only write.
        if !has_write(WRITE, self.admin_scope.is_none() || self.roles > 1) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_BODY_BYTES).contains(&settings.max_body_bytes)
            || !(1..=MAX_DOMAINS).contains(&settings.internal_domains.len())
            || settings.bypasses.len() > MAX_BYPASSES
        {
            return Err(Denial::InvalidPolicy);
        }
        validate_text(settings.text)?;
        if !settings
            .internal_domains
            .iter()
            .all(|name| valid_domain(tenant, name))
        {
            return Err(Denial::InvalidPolicy);
        }
        for entry in settings.bypasses {
            if entry.expires_at <= now || entry.expires_at > horizon {
                return Err(Denial::InvalidPolicy);
            }
            let domain = match entry.target {
                Target::Domain(name) if valid_domain(tenant, name) => name,
                Target::Domain(_) => return Err(Denial::InvalidPolicy),
                Target::Sender(address) => {
                    mailbox_domain(tenant, address).ok_or(Denial::InvalidPolicy)?
                }
            };
            if settings.internal(domain) {
                return Err(Denial::InvalidPolicy);
            }
        }
        // Reserve the v1 prefix and up to 19 decimal digits for the rule ID.
        let mut marker = String::new();
        marker
            .try_reserve_exact("setjoin-disclaimer:v1:9223372036854775807:".len())
            .map_err(|_| Denial::Capacity)?;
        write!(
            marker,
            "setjoin-disclaimer:v1:{}:",
            settings.trigger.rule_id
        )
        .map_err(|_| Denial::Capacity)?;
        Ok(Guard {
            settings,
            marker,
            last_now: now,
        })
    }
}

fn horizon(now: i64) -> Result<i64, Denial> {
    if now < 0 {
        return Err(Denial::InvalidClock);
    }
    now.checked_add(MAX_BYPASS_SECONDS)
        .ok_or(Denial::InvalidClock)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn validate_text(text: &str) -> Result<(), Denial> {
    if text.len() > MAX_BANNER_BYTES || text.trim().is_empty() || text.chars().any(forbidden) {
        return Err(Denial::InvalidPolicy);
    }
    // Reject active-content syntax even in the plain alternative. This check
    // supplements escaping, which always runs independently in the MIME codec.
    let mut folded = String::new();
    folded
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    folded.extend(
        text.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase()),
    );
    if [
        "setjoin-disclaimer:",
        "<script",
        "</script",
        "<iframe",
        "<svg",
        "<object",
        "javascript:",
        "vbscript:",
    ]
    .iter()
    .any(|token| folded.contains(token))
        || text.match_indices(['=', ':']).any(|(at, delimiter)| {
            let Some(left) = text.get(..at) else {
                return true;
            };
            let name = left
                .trim_end()
                .rsplit(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or_default();
            if delimiter == "=" {
                name.split_at_checked(2).is_some_and(|(prefix, event)| {
                    prefix.eq_ignore_ascii_case("on") && !event.is_empty()
                })
            } else {
                ["data", "file", "blob", "filesystem"]
                    .iter()
                    .any(|scheme| name.eq_ignore_ascii_case(scheme))
            }
        })
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok(())
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // The shared validator rejects numeric hosts and runs the same IDNA
    // special-host parser as url::Host::parse via authz.
    DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

fn mailbox_domain(tenant: i64, address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        && valid_domain(tenant, domain))
    .then_some(domain)
}

impl Settings<'_> {
    // The shared codec authenticates blocks at either edge or between other
    // rules. A warning must also precede all sender-controlled content.
    fn check_position(&self, body: &Body<'_>, marker: &str) -> Result<(), Denial> {
        let Body::Clear { plain, html } = body else {
            return Ok(());
        };
        let mut remaining = self.max_body_bytes;
        for (part, open) in [(plain, "["), (html, "<!--")] {
            let Some(part) = part else { continue };
            remaining = remaining
                .checked_sub(part.len())
                .ok_or(Denial::Injection(inject::Denial::Limit))?;
            if part
                .split_once(marker)
                .is_some_and(|(before, _)| before != open)
            {
                return Err(Denial::Injection(inject::Denial::ConflictingMarker));
            }
        }
        Ok(())
    }

    fn internal(&self, domain: &str) -> bool {
        self.internal_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    }

    fn exemption(&self, author: Author<'_>, now: i64) -> Result<Option<Outcome>, Denial> {
        let domain =
            mailbox_domain(self.trigger.tenant_id, author.from).ok_or(Denial::InvalidSender)?;
        let Some(verified) = author.verified_from else {
            return Ok(None);
        };
        // Fold the ASCII local part as well as the domain for every comparison.
        if !author.from.eq_ignore_ascii_case(verified) {
            return Err(Denial::InvalidSender);
        }
        if self.internal(domain) {
            return Ok(Some(Outcome::Internal));
        }
        let exempt = self.bypasses.iter().any(|entry| {
            now < entry.expires_at
                && match entry.target {
                    Target::Sender(address) => address.eq_ignore_ascii_case(author.from),
                    Target::Domain(name) => name.eq_ignore_ascii_case(domain),
                }
        });
        Ok(exempt.then_some(Outcome::Bypassed))
    }
}

/// One bounded snapshot per tenant. No independently writable bypass flag.
pub struct Guard<'a> {
    settings: Settings<'a>,
    marker: String,
    last_now: i64,
}

impl<'a> Guard<'a> {
    /// All changes, including adding or removing exceptions, require both
    /// principals from the same live request.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        settings: Settings<'a>,
        now: i64,
    ) -> Result<Self, Denial> {
        let access = Access {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            domain: user.domain_id(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
        };
        access.admit(settings, now, |required, global| {
            admin.require_any_permission(required).is_ok()
                && (!global || admin.global_any(required))
        })
    }

    /// Consume trusted UTC Unix seconds. Missing authentication always warns.
    /// A protected or ambiguous external body cannot silently skip the banner.
    pub fn apply(
        &mut self,
        tenant: &Tenant<'_>,
        message: &mut Message<'_>,
        author: Author<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        if tenant.tenant_id != self.settings.trigger.tenant_id
            || tenant.tenant_id != message.scope.tenant_id
            || message.scope != author.scope
            || message.scope.message_id == [0; 16]
            || CtOutput::<Sha256>::new((*tenant.marker_key).into()) == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidScope);
        }
        horizon(now)?;
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let exemption = self.settings.exemption(author, now)?;
        self.last_now = now;
        if let Some(outcome) = exemption {
            return Ok(outcome);
        }
        self.settings.check_position(&message.body, &self.marker)?;
        let rule = inject::Rule {
            trigger: self.settings.trigger,
            text: self.settings.text,
            placement: inject::Placement::Prepend,
            fallback: inject::Fallback::Reject,
            max_body_bytes: self.settings.max_body_bytes,
        };
        match inject::apply(tenant, message, rule).map_err(Denial::Injection)? {
            inject::Outcome::Inserted => Ok(Outcome::Inserted),
            inject::Outcome::AlreadyPresent => Ok(Outcome::AlreadyPresent),
            inject::Outcome::Wrapped(reason) | inject::Outcome::Ignored(reason) => {
                Err(Denial::Injection(inject::Denial::Rejected(reason)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: Tenant<'static> = Tenant {
        tenant_id: 7,
        marker_key: &[17; 32],
    };
    const SCOPE: Scope = Scope {
        tenant_id: 7,
        message_id: [33; 16],
    };
    const SETTINGS: Settings<'static> = Settings {
        trigger: Trigger {
            tenant_id: 7,
            rule_id: 42,
        },
        text: "外部 <alert> & \"don't\"",
        internal_domains: &["local.test"],
        bypasses: &[
            Bypass {
                target: Target::Sender("Partner@outside.test"),
                expires_at: 20,
            },
            Bypass {
                target: Target::Domain("Allowed.test"),
                expires_at: 30,
            },
        ],
        max_body_bytes: MAX_BODY_BYTES,
    };

    fn access<'a>() -> Access<'a> {
        let actor = (ActorId::new(4).unwrap(), Generation(3));
        Access {
            user: actor,
            admin: actor,
            guest: false,
            impersonated: false,
            agent: false,
            domain: Some(7),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: None,
        }
    }

    fn guard(settings: Settings<'_>) -> Result<Guard<'_>, Denial> {
        access().admit(settings, 0, |_, _| true)
    }

    fn author(from: &str) -> Author<'_> {
        Author {
            scope: SCOPE,
            from,
            verified_from: Some(from),
        }
    }

    fn message(plain: &str, html: &str) -> Message<'static> {
        Message {
            scope: SCOPE,
            body: Body::Clear {
                plain: Some(plain.into()),
                html: Some(html.into()),
            },
        }
    }

    fn parts<'a>(msg: &'a Message<'_>) -> (&'a str, &'a str) {
        let Body::Clear {
            plain: Some(p),
            html: Some(h),
        } = &msg.body
        else {
            panic!("expected alternatives")
        };
        (p, h)
    }

    #[test]
    fn eligibility_scope_generation_and_sod_precede_permission_lookup() {
        let zero = (access().user.0, Generation(0));
        for denied in [
            Access {
                user: zero,
                admin: zero,
                ..access()
            },
            Access {
                admin: (access().user.0, Generation(4)),
                ..access()
            },
            Access {
                admin: (ActorId::new(5).unwrap(), Generation(3)),
                ..access()
            },
            Access {
                guest: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(8),
                admin_scope: None,
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
        ] {
            assert_eq!(
                denied.admit(SETTINGS, 0, |_, _| panic!("lookup")).err(),
                Some(Denial::Forbidden)
            );
        }
        for classes in [
            vec![],
            vec!["system"],
            vec!["audit"],
            vec!["Security"],
            vec!["security", "audit"],
        ] {
            let classes = classes.into_iter().map(str::to_owned).collect();
            let denied = Access {
                sod: Some(&classes),
                ..access()
            };
            assert_eq!(
                denied.admit(SETTINGS, 0, |_, _| panic!("lookup")).err(),
                Some(Denial::Forbidden)
            );
        }
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                access().admit(SETTINGS, now, |_, _| panic!("lookup")).err(),
                Some(Denial::InvalidClock)
            );
        }
    }

    #[test]
    fn only_the_two_writes_can_authorize_policy_and_exceptions() {
        let security = BTreeSet::from(["security".to_owned()]);
        for (scope, roles, needs_global) in
            [(Some(7), 1, false), (Some(7), 2, true), (None, 1, true)]
        {
            let admin = Access {
                admin_scope: scope,
                roles,
                sod: Some(&security),
                ..access()
            };
            for permission in [
                "security.write",
                "compliance.write",
                "security.read",
                "*",
                "mail.pipeline",
            ] {
                for global in [false, true] {
                    let result = admin.admit(SETTINGS, 0, |required, check_global| {
                        required.contains(&permission) && (!check_global || global)
                    });
                    let write = matches!(permission, "security.write" | "compliance.write");
                    assert_eq!(result.is_ok(), write && (!needs_global || global));
                }
            }
        }
    }

    #[test]
    fn only_verified_exact_internal_or_exempt_senders_skip_the_warning() -> Result<(), Denial> {
        let mut guard = guard(SETTINGS)?;
        for (from, proof, expected) in [
            ("a@LOCAL.test", Some("A@local.test"), Outcome::Internal),
            (
                "PARTNER@outside.test",
                Some("partner@OUTSIDE.test"),
                Outcome::Bypassed,
            ),
            ("a@allowed.test", Some("a@allowed.test"), Outcome::Bypassed),
            ("a@local.test", None, Outcome::Inserted),
            ("Partner@outside.test", None, Outcome::Inserted),
            ("a@allowed.test", None, Outcome::Inserted),
            (
                "a@sub.allowed.test",
                Some("a@sub.allowed.test"),
                Outcome::Inserted,
            ),
            (
                "a@local.test.evil",
                Some("a@local.test.evil"),
                Outcome::Inserted,
            ),
            ("a@outside.test", Some("a@outside.test"), Outcome::Inserted),
        ] {
            let mut msg = message("plain", "html");
            let result = guard.apply(
                &TENANT,
                &mut msg,
                Author {
                    verified_from: proof,
                    ..author(from)
                },
                0,
            );
            assert_eq!(result, Ok(expected));
            assert_eq!(
                parts(&msg) == ("plain", "html"),
                result != Ok(Outcome::Inserted)
            );
        }
        Ok(())
    }

    #[test]
    fn retries_escape_once_and_charge_both_complete_alternatives() -> Result<(), Denial> {
        let sender = author("private@example.test");
        let mut msg = message("plain\r\n", "<p>secret</p>");
        let mut first = guard(SETTINGS)?;
        assert_eq!(
            first.apply(&TENANT, &mut msg, sender, 0),
            Ok(Outcome::Inserted)
        );
        let (p, h) = parts(&msg);
        assert!(
            p.starts_with("[setjoin-disclaimer:")
                && p.ends_with("\r\n外部 <alert> & \"don't\"\r\nplain\r\n")
        );
        assert!(
            h.starts_with("<!--setjoin-disclaimer:")
                && h.ends_with(
                    "<div>外部 &lt;alert&gt; &amp; &quot;don&#39;t&quot;</div><p>secret</p>"
                )
        );
        let exact = p.len() + h.len();
        let mut retry = message(p, h);
        let mut fit = guard(Settings {
            max_body_bytes: exact,
            ..SETTINGS
        })?;
        assert_eq!(
            fit.apply(&TENANT, &mut retry, sender, 1),
            Ok(Outcome::AlreadyPresent)
        );
        assert!(retry.body == msg.body);
        let mut partial = message(p, "<p>secret</p>");
        let mut short = guard(Settings {
            max_body_bytes: exact - 1,
            ..SETTINGS
        })?;
        assert_eq!(
            short.apply(&TENANT, &mut partial, sender, 1),
            Err(Denial::Injection(inject::Denial::Limit))
        );
        assert!(parts(&partial) == (p, "<p>secret</p>"));
        assert_eq!(
            fit.apply(&TENANT, &mut partial, sender, 1),
            Ok(Outcome::Inserted)
        );
        assert!(partial.body == msg.body);
        Ok(())
    }

    #[test]
    fn forged_moved_duplicate_and_replayed_markers_fail_atomically() -> Result<(), Denial> {
        let mut guard = guard(SETTINGS)?;
        let sender = author("sender@example.test");
        let mut msg = message("plain", "html");
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 0),
            Ok(Outcome::Inserted)
        );
        let (_, h) = parts(&msg);
        for bad in [
            "<!--setjoin-disclaimer:v1:42:1:fake-->".to_owned(),
            h.replace("alert", "changed"),
            format!("<div hidden>{h}</div>"),
            format!("{h}{h}"),
            h.to_owned(),
        ] {
            let mut attempt = message("unchanged", &bad);
            if bad == h {
                attempt.scope.message_id = [99; 16];
            }
            let proof = Author {
                scope: attempt.scope,
                ..sender
            };
            let result = guard.apply(&TENANT, &mut attempt, proof, 0);
            assert_eq!(
                result,
                Err(Denial::Injection(inject::Denial::ConflictingMarker))
            );
            assert!(parts(&attempt) == ("unchanged", bad.as_str()));
        }
        Ok(())
    }

    #[test]
    fn scope_and_clock_failures_cannot_extend_or_poison_bypasses() -> Result<(), Denial> {
        let mut guard = guard(SETTINGS)?;
        let mut msg = message("p", "h");
        let sender = author("partner@outside.test");
        for tenant in [
            Tenant {
                tenant_id: 8,
                ..TENANT
            },
            Tenant {
                marker_key: &[0; 32],
                ..TENANT
            },
        ] {
            assert_eq!(
                guard.apply(&tenant, &mut msg, sender, 100),
                Err(Denial::InvalidScope)
            );
        }
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                message_id: [1; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                guard.apply(&TENANT, &mut msg, Author { scope, ..sender }, -1),
                Err(Denial::InvalidScope)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.apply(&TENANT, &mut msg, sender, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 19),
            Ok(Outcome::Bypassed)
        );
        assert!(parts(&msg) == ("p", "h"));
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 20),
            Ok(Outcome::Inserted)
        );
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 19),
            Err(Denial::InvalidClock)
        );
        Ok(())
    }

    #[test]
    fn policy_caps_and_complete_exception_inventory_are_strict() {
        for max_body_bytes in [0, MAX_BODY_BYTES + 1, usize::MAX] {
            assert_eq!(
                guard(Settings {
                    max_body_bytes,
                    ..SETTINGS
                })
                .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let entry = Bypass {
            target: Target::Domain("external.test"),
            expires_at: MAX_BYPASS_SECONDS,
        };
        for bad in [
            Bypass {
                expires_at: 0,
                ..entry
            },
            Bypass {
                expires_at: MAX_BYPASS_SECONDS + 1,
                ..entry
            },
            Bypass {
                target: Target::Domain("local.test"),
                ..entry
            },
            Bypass {
                target: Target::Domain("*.external.test"),
                ..entry
            },
            Bypass {
                target: Target::Sender("a..b@example.test"),
                ..entry
            },
        ] {
            assert_eq!(
                guard(Settings {
                    bypasses: &[entry, bad],
                    ..SETTINGS
                })
                .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert!(guard(Settings {
            bypasses: &[entry; MAX_BYPASSES],
            ..SETTINGS
        })
        .is_ok());
        assert_eq!(
            guard(Settings {
                bypasses: &[entry; MAX_BYPASSES + 1],
                ..SETTINGS
            })
            .err(),
            Some(Denial::InvalidPolicy)
        );
        for internal_domains in [
            &[][..],
            &["bad.0xff"][..],
            &["local.test"; MAX_DOMAINS + 1][..],
        ] {
            assert_eq!(
                guard(Settings {
                    internal_domains,
                    ..SETTINGS
                })
                .err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn single_line_plain_text_only_before_any_body_edit() {
        assert_eq!(
            validate_text("External profile: check the metadata: 1 < 2."),
            Ok(())
        );
        for text in [
            "",
            "   ",
            "<ScRipT>alert(1)</script>",
            "<img OnError =x>",
            "onload=alert(1)",
            "oNpointerenter=x",
            "JaVa Script :alert(1)",
            "vbscript:x",
            "data:text/html,x",
            "FILE:///x",
            "setjoin-disclaimer:v1:",
        ] {
            assert_eq!(validate_text(text), Err(Denial::InvalidPolicy));
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let text = format!("sensitive{c}banner");
            let result = guard(Settings {
                text: &text,
                ..SETTINGS
            })
            .err();
            assert_eq!(format!("{result:?}"), "Some(InvalidPolicy)");
        }
        let full = "é".repeat(MAX_BANNER_BYTES / 2);
        assert_eq!(validate_text(&full), Ok(()));
        assert_eq!(
            validate_text(&format!("{full} ")),
            Err(Denial::InvalidPolicy)
        );
    }

    #[test]
    fn invalid_evidence_and_protected_mail_have_content_free_denials() -> Result<(), Denial> {
        let mut guard = guard(SETTINGS)?;
        let mut msg = message("recipient@local.test", "private subject");
        for sender in [
            author("bad..sender@example.test"),
            author("bad@127.1"),
            author("a@xn--.test"),
            Author {
                verified_from: Some("other@example.test"),
                ..author("private@example.test")
            },
        ] {
            let result = guard.apply(&TENANT, &mut msg, sender, 99);
            assert_eq!(format!("{result:?}"), "Err(InvalidSender)");
        }
        assert!(parts(&msg) == ("recipient@local.test", "private subject"));
        msg.body = Body::Unknown;
        let sender = author("private@example.test");
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 1),
            Err(Denial::Injection(inject::Denial::UnknownProtection))
        );
        let reason = inject::Protection::SmimeSigned;
        msg.body = Body::Protected {
            reason,
            original: b"original",
        };
        assert_eq!(
            guard.apply(&TENANT, &mut msg, sender, 1),
            Err(Denial::Injection(inject::Denial::Rejected(reason)))
        );
        assert!(matches!(
            msg.body,
            Body::Protected {
                original: b"original",
                ..
            }
        ));
        Ok(())
    }
}
