//! Offline append for one transport rule generation. Serialize live observations
//! and attempts through the same guard, restoring durable fences before reuse.
//! Supply trusted relay history, a stable delivery ID and the dedicated tenant
//! marker key independently of message headers. The MIME owner must verify safe
//! insertion boundaries and protection before editing, then enforce wire limits
//! and sign after all edits. Every denial stops delivery.
//!
//! The binding fences authorization and limits. The shared v1 markers identify
//! a notice by tenant key, delivery, rule ID, format and content. A generation
//! change alone must not stack a second identical notice on the same delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::disclaimer_inject_guard as inject;
pub use crate::disclaimer_inject_guard::{
    Body, Message, Scope, Tenant, MAX_BODY_BYTES, MAX_DISCLAIMER_BYTES,
};
pub use crate::rule_action_throttle::MAX_HOPS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// System column of admin-identity's private PERM_CLASSES, including shared reads.
// The parity test checks the entire set, not just the required pipeline grant.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    /// Rule revision, independent of the administrator's session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive UTF-8 bytes per notice, before and after HTML escaping.
    pub max_disclaimer_bytes: usize,
    /// Combined decoded alternatives including markers, wrappers and separators.
    pub max_body_bytes: usize,
    /// Includes the current relay pass, even for a duplicate.
    pub max_hops: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_disclaimer_bytes: MAX_DISCLAIMER_BYTES,
        max_body_bytes: MAX_BODY_BYTES,
        max_hops: MAX_HOPS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_disclaimer_bytes).contains(&self.max_disclaimer_bytes)
            || !(1..=ceiling.max_body_bytes).contains(&self.max_body_bytes)
            || !(1..=ceiling.max_hops).contains(&self.max_hops)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Report known fences even if the policy is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Relay<'a> {
    pub binding: Binding,
    pub scope: Scope,
    pub tenant: &'a Tenant<'a>,
    /// One-based server hop number. Use None for incomplete history.
    pub hop: Option<usize>,
    /// Fully expanded single-line text. Never pass a raw HTML fragment.
    pub template: &'a str,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    Quarantined,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    HopLimit,
    InvalidTemplate,
    DisclaimerLimit,
    Capacity,
    Injection(inject::Denial),
}

// Only sealed principals from the same live admission populate this projection.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        let expected = "system";
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: None,
        })
    }

    /// Clockless and independent of grants. Stronger evidence can supersede a
    /// terminal denial. Quarantine ends when a fresh snapshot clears it.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh principals and trusted UTC Unix seconds. A retry must pass
    /// the same checks as an initial insert, including both byte budgets.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        relay: Relay<'_>,
        message: &mut Message<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.apply_with(live, relay, message, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn apply_with(
        &mut self,
        live: &Snapshot,
        relay: Relay<'_>,
        message: &mut Message<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Outcome, Denial> {
        // A misrouted attempt cannot hide valid evidence or learn a latch.
        let observation = self.observe(live);
        let tenant_id = self.binding.tenant_id;
        if relay.binding != self.binding
            || relay.tenant.tenant_id != tenant_id
            || relay.scope.tenant_id != tenant_id
            || relay.scope != message.scope
            || relay.scope.message_id == [0; 16]
            || CtOutput::<Sha256>::new((*relay.tenant.marker_key).into())
                == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        authorize(tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;

        // Only validated restrictions persist, including across a refused edit.
        let held = &mut self.held_floor;
        held.max_disclaimer_bytes = held.max_disclaimer_bytes.min(policy.max_disclaimer_bytes);
        held.max_body_bytes = held.max_body_bytes.min(policy.max_body_bytes);
        held.max_hops = held.max_hops.min(policy.max_hops);
        self.last_now = Some(now);
        if relay.hop.is_none_or(|n| !(1..=held.max_hops).contains(&n)) {
            return Err(Denial::HopLimit);
        }
        let html = matches!(message.body, Body::Clear { html: Some(_), .. });
        validate_template(relay.template, held.max_disclaimer_bytes, html)?;

        // The shared codec checks every alternative and authenticates the exact
        // rendered notice, rule and delivery before reporting a duplicate.
        let rule = inject::Rule {
            trigger: inject::Trigger {
                tenant_id,
                rule_id: self.binding.rule_id,
            },
            text: relay.template,
            placement: inject::Placement::Append,
            fallback: inject::Fallback::Reject,
            max_body_bytes: held.max_body_bytes,
        };
        match inject::apply(relay.tenant, message, rule).map_err(Denial::Injection)? {
            inject::Outcome::Inserted => Ok(Outcome::Inserted),
            inject::Outcome::AlreadyPresent => Ok(Outcome::AlreadyPresent),
            inject::Outcome::Ignored(reason) | inject::Outcome::Wrapped(reason) => {
                Err(Denial::Injection(inject::Denial::Rejected(reason)))
            }
        }
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn event_assignment(text: &str) -> bool {
    text.split_inclusive('=')
        .filter_map(|chunk| chunk.strip_suffix('='))
        .any(|left| {
            left.trim_end()
                .rsplit(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .and_then(|name| name.split_at_checked(2))
                .is_some_and(|(prefix, event)| {
                    prefix.eq_ignore_ascii_case("on") && !event.is_empty()
                })
        })
}

fn validate_template(text: &str, limit: usize, html: bool) -> Result<(), Denial> {
    if text.len() > limit {
        return Err(Denial::DisclaimerLimit);
    }
    // Reject tag openers even in plain mail. Literal comparisons are escaped
    // independently by the codec when an HTML alternative exists.
    let tag = text
        .as_bytes()
        .windows(2)
        .any(|pair| matches!(pair, [b'<', b'a'..=b'z' | b'A'..=b'Z' | b'/' | b'!' | b'?']));
    if text.trim().is_empty() || text.chars().any(forbidden) || tag || event_assignment(text) {
        return Err(Denial::InvalidTemplate);
    }
    // ASCII folding cannot expand UTF-8. Keep this comparison view separate
    // from both the original text and the escaped byte count.
    let mut folded = String::new();
    folded
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = limit;
    for c in text.chars() {
        if c != ' ' {
            folded.push(c.to_ascii_lowercase());
        }
        if html {
            let bytes = match c {
                '&' => "&amp;".len(),
                '<' | '>' => "&lt;".len(),
                '"' => "&quot;".len(),
                '\'' => "&#39;".len(),
                _ => c.len_utf8(),
            };
            remaining = remaining
                .checked_sub(bytes)
                .ok_or(Denial::DisclaimerLimit)?;
        }
    }
    if [
        "setjoin-disclaimer:",
        "<script",
        "</script",
        "<iframe",
        "<meta",
        "<svg",
        "<object",
        "<embed",
        "<style",
        "javascript:",
        "vbscript:",
        "data:text/html",
    ]
    .iter()
    .any(|token| folded.contains(token))
    {
        return Err(Denial::InvalidTemplate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Outcome::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 12,
        generation: Generation(3),
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        disabled: false,
        revoked: false,
        legal_hold: false,
        immutable: false,
        locked: false,
        quarantined: false,
        policy: Some(Policy::MAX),
    };
    const TENANT: Tenant<'static> = Tenant {
        tenant_id: 7,
        marker_key: &[8; 32],
    };
    const RELAY: Relay<'static> = Relay {
        binding: BINDING,
        scope: Scope {
            tenant_id: 7,
            message_id: [9; 16],
        },
        tenant: &TENANT,
        hop: Some(1),
        template: "Notice",
    };

    fn clear(plain: &str, html: &str) -> Message<'static> {
        Message {
            scope: RELAY.scope,
            body: Body::Clear {
                plain: Some(plain.into()),
                html: Some(html.into()),
            },
        }
    }

    fn parts<'a>(message: &'a Message<'_>) -> (&'a str, &'a str) {
        let Body::Clear {
            plain: Some(p),
            html: Some(h),
        } = &message.body
        else {
            panic!("expected clear alternatives")
        };
        (p, h)
    }

    fn run(
        guard: &mut Guard,
        live: &Snapshot,
        relay: Relay<'_>,
        msg: &mut Message<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        guard.apply_with(live, relay, msg, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn escapes_only_the_notice_and_charges_rendered_utf8_bytes() -> Result<(), Denial> {
        let text = "条款 < 5 & > '\"";
        let escaped = "条款 &lt; 5 &amp; &gt; &#39;&quot;";
        let relay = Relay {
            template: text,
            ..RELAY
        };
        let mut msg = clear("a\r\nb", "<p>a &amp; b</p>");
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let limit = |max_disclaimer_bytes| Snapshot {
            policy: Some(Policy {
                max_disclaimer_bytes,
                ..Policy::MAX
            }),
            ..LIVE
        };
        assert_eq!(
            run(&mut guard, &limit(escaped.len()), relay, &mut msg, 0),
            Ok(Inserted)
        );
        let (p, h) = parts(&msg);
        assert!(p.starts_with("a\r\nb\r\n[") && p.ends_with(text));
        assert!(h.starts_with("<p>a &amp; b</p><!--"));
        assert!(h.ends_with(&format!("<div>{escaped}</div>")));
        let exact = p.len() + h.len();
        let once = clear(p, h);
        let budget = |max_body_bytes| Snapshot {
            policy: Some(Policy {
                max_body_bytes,
                ..Policy::MAX
            }),
            ..LIVE
        };
        assert_eq!(
            run(&mut guard, &budget(exact), relay, &mut msg, 0),
            Ok(AlreadyPresent)
        );
        assert_eq!(
            run(&mut guard, &limit(escaped.len() - 1), relay, &mut msg, 1),
            Err(DisclaimerLimit)
        );
        assert!(msg.body == once.body);
        let mut fresh = clear("a\r\nb", "<p>a &amp; b</p>");
        assert_eq!(
            run(&mut guard, &LIVE, relay, &mut fresh, 2),
            Err(DisclaimerLimit)
        );
        let mut other = Guard::new(BINDING, Policy::MAX)?;
        assert_eq!(
            run(&mut other, &budget(exact - 1), relay, &mut fresh, 0),
            Err(Injection(inject::Denial::Limit))
        );
        assert_eq!(parts(&fresh), ("a\r\nb", "<p>a &amp; b</p>"));
        let exact_text = "é".repeat(MAX_DISCLAIMER_BYTES / 2);
        assert_eq!(
            validate_template(&exact_text, MAX_DISCLAIMER_BYTES, true),
            Ok(())
        );
        assert_eq!(
            validate_template(&(exact_text + "!"), MAX_DISCLAIMER_BYTES, false),
            Err(DisclaimerLimit)
        );
        Ok(())
    }

    #[test]
    fn authenticates_duplicates_across_hops_other_rules_and_line_endings() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut msg = clear("Notice", "<p>Notice</p>");
        assert_eq!(run(&mut guard, &LIVE, RELAY, &mut msg, 1), Ok(Inserted));
        let binding = Binding {
            rule_id: 120,
            ..BINDING
        };
        let mut other = Guard::new(binding, Policy::MAX)?;
        let second = Relay {
            binding,
            template: "Other",
            hop: Some(2),
            ..RELAY
        };
        assert_eq!(
            run(
                &mut other,
                &Snapshot { binding, ..LIVE },
                second,
                &mut msg,
                2
            ),
            Ok(Inserted)
        );
        let (p, h) = parts(&msg);
        let lf = p.replace("\r\n", "\n");
        let mut retry = clear(&lf, h);
        let mut next = Guard::new(BINDING, Policy::MAX)?;
        let relay = Relay {
            hop: Some(MAX_HOPS),
            ..RELAY
        };
        assert_eq!(
            run(&mut next, &LIVE, relay, &mut retry, 3),
            Ok(AlreadyPresent)
        );
        assert_eq!(parts(&retry), (lf.as_str(), h));
        for hop in [None, Some(0), Some(MAX_HOPS + 1), Some(usize::MAX)] {
            assert_eq!(
                run(&mut next, &LIVE, Relay { hop, ..relay }, &mut retry, 3),
                Err(HopLimit)
            );
        }
        assert_eq!(parts(&retry), (lf.as_str(), h));
        Ok(())
    }

    #[test]
    fn forged_or_replayed_blocks_never_skip_or_partially_append() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut msg = clear("p", "h");
        assert_eq!(run(&mut guard, &LIVE, RELAY, &mut msg, 0), Ok(Inserted));
        let (p, h) = parts(&msg);
        let conflict = Err(Injection(inject::Denial::ConflictingMarker));
        for bad in [
            h.replace("Notice", "Edited"),
            format!("{h}{h}"),
            "<!--setjoin-disclaimer:12-->".into(),
        ] {
            let mut retry = clear("unstamped", &bad);
            assert_eq!(run(&mut guard, &LIVE, RELAY, &mut retry, 0), conflict);
            assert_eq!(parts(&retry), ("unstamped", bad.as_str()));
        }
        let other = Tenant {
            marker_key: &[2; 32],
            ..TENANT
        };
        for relay in [
            Relay {
                scope: Scope {
                    message_id: [1; 16],
                    ..RELAY.scope
                },
                ..RELAY
            },
            Relay {
                tenant: &other,
                ..RELAY
            },
            Relay {
                template: "Changed",
                ..RELAY
            },
        ] {
            let mut retry = clear(p, h);
            retry.scope = relay.scope;
            assert_eq!(run(&mut guard, &LIVE, relay, &mut retry, 0), conflict);
            assert!(retry.body == msg.body);
        }
        Ok(())
    }

    #[test]
    fn rejects_active_templates_and_hidden_characters_even_for_plain_mail() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut msg = Message {
            scope: RELAY.scope,
            body: Body::Clear {
                plain: Some("body".into()),
                html: None,
            },
        };
        for template in [
            "",
            "  ",
            "<ScRiPT>x</script>",
            "< iFrAmE src=x>",
            "<mEtA http-equiv='refresh'>",
            "< m e t a http-equiv=refresh>",
            "<img src=x onerror=run()>",
            "<svg/onload=x>",
            "<a href='https://example.invalid'>x</a>",
            "x ONClick = y",
            "OnLoad=x",
            "javascript:alert(1)",
            "VBScript:run",
            "[SETJOIN-disclaimer:v1:12:]",
            "<!--x-->",
        ] {
            assert_eq!(
                run(&mut guard, &LIVE, Relay { template, ..RELAY }, &mut msg, 0),
                Err(InvalidTemplate)
            );
        }
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            assert_eq!(
                validate_template(&format!("x{c}y"), 64, false),
                Err(InvalidTemplate)
            );
        }
        assert!(matches!(msg.body, Body::Clear {plain: Some(ref p), html: None} if p == "body"));
        Ok(())
    }

    #[test]
    fn binding_precedes_latches_but_misrouted_attempts_cannot_mask_live_fences(
    ) -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 13,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            let mut msg = clear("p", "h");
            let blocked = Snapshot {
                disabled: true,
                policy: None,
                ..LIVE
            };
            assert_eq!(
                guard.apply_with(
                    &blocked,
                    Relay { binding, ..RELAY },
                    &mut msg,
                    -1,
                    |_| unreachable!()
                ),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(
                run(&mut guard, &LIVE, RELAY, &mut msg, i64::MAX),
                Err(Disabled)
            );
            assert_eq!(parts(&msg), ("p", "h"));
        }
        Ok(())
    }

    #[test]
    fn clockless_fences_precede_policy_clock_and_authorization() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut msg = clear("p", "h");
        let off = Snapshot {
            disabled: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (off, Disabled),
            (
                Snapshot {
                    revoked: true,
                    ..off
                },
                Revoked,
            ),
            (
                Snapshot {
                    locked: true,
                    revoked: true,
                    ..off
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    revoked: true,
                    ..off
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    locked: true,
                    immutable: true,
                    revoked: true,
                    ..off
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                guard.apply_with(&live, RELAY, &mut msg, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(run(&mut guard, &off, RELAY, &mut msg, 0), Err(reason));
            assert_eq!(guard.last_now, None);
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_clock_or_scope_never_poison_future_attempts() -> Result<(), Denial> {
        let ceiling = Policy {
            max_disclaimer_bytes: 32,
            max_hops: 3,
            max_body_bytes: 1024,
        };
        let mut guard = Guard::new(BINDING, ceiling)?;
        let mut msg = clear("p", "h");
        let live = Snapshot {
            policy: Some(ceiling),
            ..LIVE
        };
        for bad in [0, MAX_DISCLAIMER_BYTES + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(
                    BINDING,
                    Policy {
                        max_disclaimer_bytes: bad,
                        ..ceiling
                    }
                ),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            None,
            Some(Policy {
                max_disclaimer_bytes: 0,
                ..ceiling
            }),
            Some(Policy {
                max_disclaimer_bytes: 33,
                max_hops: 1,
                ..ceiling
            }),
            Some(Policy {
                max_disclaimer_bytes: 1,
                max_hops: 4,
                ..ceiling
            }),
            Some(Policy {
                max_disclaimer_bytes: 1,
                max_body_bytes: 1025,
                ..ceiling
            }),
            Some(Policy {
                max_body_bytes: 0,
                ..ceiling
            }),
            Some(Policy {
                max_hops: 0,
                ..ceiling
            }),
        ] {
            assert_eq!(
                run(
                    &mut guard,
                    &Snapshot { policy, ..live },
                    RELAY,
                    &mut msg,
                    999
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.apply_with(&live, RELAY, &mut msg, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        let wrong = Tenant {
            tenant_id: 8,
            ..TENANT
        };
        let zero = Tenant {
            marker_key: &[0; 32],
            ..TENANT
        };
        for relay in [
            Relay {
                tenant: &wrong,
                ..RELAY
            },
            Relay {
                tenant: &zero,
                ..RELAY
            },
            Relay {
                scope: Scope {
                    message_id: [4; 16],
                    ..RELAY.scope
                },
                ..RELAY
            },
        ] {
            assert_eq!(
                run(&mut guard, &live, relay, &mut msg, 999),
                Err(InvalidBinding)
            );
        }
        assert_eq!(
            guard.apply_with(&live, RELAY, &mut msg, 999, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            run(
                &mut guard,
                &Snapshot {
                    quarantined: true,
                    ..live
                },
                RELAY,
                &mut msg,
                999
            ),
            Err(Quarantined)
        );
        assert_eq!(guard.held_floor, ceiling);
        assert_eq!(guard.last_now, None);
        assert_eq!(run(&mut guard, &live, RELAY, &mut msg, 0), Ok(Inserted));
        let tight = Snapshot {
            policy: Some(Policy {
                max_hops: 1,
                ..ceiling
            }),
            ..live
        };
        let next = Relay {
            hop: Some(2),
            ..RELAY
        };
        assert_eq!(run(&mut guard, &tight, next, &mut msg, 5), Err(HopLimit));
        assert_eq!(run(&mut guard, &live, next, &mut msg, 5), Err(HopLimit));
        assert_eq!(
            run(&mut guard, &live, RELAY, &mut msg, 4),
            Err(InvalidClock)
        );
        assert_eq!(
            run(&mut guard, &live, RELAY, &mut msg, 5),
            Ok(AlreadyPresent)
        );
        Ok(())
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn exact_system_grants_and_sealed_direct_actor_are_required() {
        let actor = (ActorId::new(4).unwrap(), Generation(1));
        let stale = (actor.0, Generation(0));
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            admin_scope: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            unconfined: true,
            roles: 1,
            sod: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        let check = |access: Access<'_>| access.require_direct_user(7, |_| unreachable!());
        assert_eq!(check(a), Ok(()));
        assert_eq!(
            check(Access {
                permissions: &set(SYSTEM_PERMISSIONS),
                ..a
            }),
            Ok(())
        );
        for bad in [
            Access {
                user: stale,
                admin: stale,
                ..a
            },
            Access {
                admin: (actor.0, Generation(2)),
                ..a
            },
            Access {
                admin: (ActorId::new(8).unwrap(), actor.1),
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access { guest: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
            Access { agent: true, ..a },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { sod: None, ..a },
            Access {
                sod: Some(&set(&[])),
                ..a
            },
            Access {
                sod: Some(&set(&["security"])),
                ..a
            },
            Access {
                sod: Some(&set(&["system", "audit"])),
                ..a
            },
            Access {
                permissions: &set(&["users.read"]),
                ..a
            },
        ] {
            assert_eq!(check(bad), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "mail.pipeline.extra",
            "mail.*",
            "mail.security",
            "audit.read",
        ] {
            assert_eq!(
                check(Access {
                    permissions: &set(&["mail.pipeline", key]),
                    ..a
                }),
                Err(Forbidden)
            );
        }
        for (roles, admin_scope) in [(2, Some(7)), (1, None), (2, None)] {
            let multi = Access {
                roles,
                admin_scope,
                ..a
            };
            assert_eq!(multi.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                multi.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(())
            );
        }
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn diagnostics_are_content_free_and_opaque_mail_is_untouched() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut msg = Message {
            scope: RELAY.scope,
            body: Body::Protected {
                reason: inject::Protection::SmimeSigned,
                original: b"private body",
            },
        };
        let relay = Relay {
            template: "private-rule person@example.invalid",
            ..RELAY
        };
        let result = run(&mut guard, &LIVE, relay, &mut msg, 0);
        assert_eq!(
            format!("{result:?}"),
            "Err(Injection(Rejected(SmimeSigned)))"
        );
        assert!(matches!(
            msg.body,
            Body::Protected {
                original: b"private body",
                ..
            }
        ));
        Ok(())
    }
}
