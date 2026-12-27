//! Offline Exchange HTML disclaimer application. Serialize observations and
//! attempts through one guard per ruleset generation. The caller supplies live
//! grants, the matched rule, a dedicated tenant marker key and trusted delivery
//! history. Persist fences and depth across retries, never infer them from mail.
//!
//! The MIME owner must verify editable UTF-8 fragment boundaries and classify
//! strict signed inbound mail as Protected(DkimPreserve), including protection
//! inherited from enclosing parts. Serialize Wrapped as a plain notice plus the
//! unchanged message/rfc822, enforce wire limits and sign after all edits.
//! Any denial stops delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::disclaimer_idempotence::{self as marker, Disclaimer, Envelope, MarkerScope};
pub use crate::disclaimer_inject_guard::{
    Body, Fallback, Message, Outcome, Placement, Protection, Scope, Tenant, MAX_BODY_BYTES,
    MAX_DISCLAIMER_BYTES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_WRAPS: usize = crate::rule_action_throttle::MAX_HOPS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// The canonical PERM_CLASSES table is private to admin-identity. A parity
// test below checks the complete system column, including shared reads.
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
    pub ruleset_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive bytes of expanded UTF-8 HTML. The closed grammar only
    /// contracts when deriving plain text, even with CRLF expansion.
    pub max_disclaimer_bytes: usize,
    /// Combined decoded alternatives, markers, separators and opaque original.
    pub max_body_bytes: usize,
    pub max_wraps: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_disclaimer_bytes: MAX_DISCLAIMER_BYTES,
        max_body_bytes: MAX_BODY_BYTES,
        max_wraps: MAX_WRAPS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_disclaimer_bytes).contains(&self.max_disclaimer_bytes)
            || !(1..=ceiling.max_body_bytes).contains(&self.max_body_bytes)
            || !(1..=ceiling.max_wraps).contains(&self.max_wraps)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Revoked,
    Quarantined,
}

/// Report known fences even if the rest of the snapshot is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Relay<'a> {
    pub binding: Binding,
    /// Stable tenant-wide rule identity used by the shared v1 marker codec.
    pub rule_id: i64,
    pub scope: Scope,
    pub tenant: &'a Tenant<'a>,
    /// Fully expanded single-line HTML. No substitution after admission.
    pub template: &'a str,
    pub placement: Placement,
    pub fallback: Fallback,
}

pub struct Delivery<'a> {
    pub message: Message<'a>,
    /// Server-attested existing wrapper count, including any editable outer
    /// wrapper. None means incomplete history and cannot authorize an edit.
    pub wraps: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    NotEnabled,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidTemplate,
    DisclaimerLimit,
    WrapLimit,
    BodyLimit,
    InvalidBody,
    UnknownProtection,
    Rejected(Protection),
    ConflictingMarker,
    Capacity,
}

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
            // A different unconfined assignment cannot widen an OU-only grant.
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
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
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

    /// Observe independently of the clock and principals. Only stronger
    /// terminal evidence supersedes a latch. Quarantine is reversible.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh principals from the same admission and UTC Unix seconds.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        relay: Relay<'_>,
        delivery: &mut Delivery<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.apply_with(live, relay, delivery, now, |tenant| {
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
        delivery: &mut Delivery<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Outcome, Denial> {
        // Record matching evidence even on a misrouted attempt, but never
        // reveal a latched reason to a different binding.
        let observation = self.observe(live);
        let tenant = self.binding.tenant_id;
        if relay.binding != self.binding
            || relay.rule_id <= 0
            || relay.tenant.tenant_id != tenant
            || relay.scope.tenant_id != tenant
            || relay.scope != delivery.message.scope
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
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        authorize(tenant)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let wraps = delivery
            .wraps
            .filter(|n| *n <= MAX_WRAPS)
            .ok_or(Denial::WrapLimit)?;

        // Retain valid restrictions even if this particular edit is refused.
        let held = &mut self.held_floor;
        held.max_disclaimer_bytes = held.max_disclaimer_bytes.min(policy.max_disclaimer_bytes);
        held.max_body_bytes = held.max_body_bytes.min(policy.max_body_bytes);
        held.max_wraps = held.max_wraps.min(policy.max_wraps);
        self.last_now = Some(now);

        if wraps > held.max_wraps {
            return Err(Denial::WrapLimit);
        }
        validate_template(relay.template, held.max_disclaimer_bytes)?;
        inject(delivery, relay, wraps, *held)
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
        .filter_map(|s| s.strip_suffix('='))
        .any(|left| {
            left.trim_end()
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
                .next()
                .and_then(|name| name.get(..2))
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("on"))
        })
}

// Check literal text and tokens split across inline markup. This view is
// never emitted. The marker codec parses the original on every fallback path
// and rejects attributes, comments, style/script RAWTEXT and embedded content.
fn validate_template(template: &str, limit: usize) -> Result<(), Denial> {
    if template.len() > limit {
        return Err(Denial::DisclaimerLimit);
    }
    if template.trim().is_empty() || template.chars().any(forbidden) || template.contains("&nbsp;")
    {
        return Err(Denial::InvalidTemplate);
    }
    let mut view = String::new();
    view.try_reserve_exact(template.len())
        .map_err(|_| Denial::Capacity)?;
    let mut rest = template;
    while let Some((text, tag)) = rest.split_once('<') {
        view.push_str(text);
        (_, rest) = tag.split_once('>').ok_or(Denial::InvalidTemplate)?;
    }
    view.push_str(rest);
    if event_assignment(template) || event_assignment(&view) {
        return Err(Denial::InvalidTemplate);
    }
    view.make_ascii_lowercase();
    view.retain(|c| c != ' ');
    if ["javascript:", "vbscript:", "data:", "setjoin-disclaimer:"]
        .iter()
        .any(|s| view.contains(s))
    {
        return Err(Denial::InvalidTemplate);
    }
    Ok(())
}

fn render(envelope: &mut Envelope, relay: Relay<'_>, budget: usize) -> Result<Outcome, Denial> {
    let rule = Disclaimer {
        rule_id: relay.rule_id,
        placement: relay.placement,
        plain: None,
        html: Some(relay.template),
    };
    let scope = MarkerScope {
        key: relay.tenant.marker_key,
        message_id: relay.scope.message_id,
    };
    match marker::apply(envelope, rule, &scope, budget) {
        Ok(marker::Outcome::Inserted) => Ok(Outcome::Inserted),
        Ok(marker::Outcome::AlreadyPresent) => Ok(Outcome::AlreadyPresent),
        Ok(marker::Outcome::Preserved) | Err(marker::Error::InvalidBody) => {
            Err(Denial::InvalidBody)
        }
        Err(marker::Error::InvalidScope | marker::Error::InvalidRule) => {
            Err(Denial::InvalidBinding)
        }
        Err(marker::Error::ConflictingMarker) => Err(Denial::ConflictingMarker),
        Err(marker::Error::Limit) => Err(Denial::BodyLimit),
        Err(marker::Error::InvalidHtml | marker::Error::InvalidDisclaimer) => {
            Err(Denial::InvalidTemplate)
        }
    }
}

fn inject(
    delivery: &mut Delivery<'_>,
    relay: Relay<'_>,
    wraps: usize,
    policy: Policy,
) -> Result<Outcome, Denial> {
    let body = &mut delivery.message.body;
    let (reason, original, existing) = match body {
        Body::Unknown => return Err(Denial::UnknownProtection),
        Body::Clear { plain, html } => {
            // The codec commits both alternatives atomically. Restore ownership
            // on every result, including a conflict in the second alternative.
            let mut envelope = Envelope::Clear {
                plain: plain.take(),
                html: html.take(),
            };
            let result = render(&mut envelope, relay, policy.max_body_bytes);
            let Envelope::Clear { plain: p, html: h } = envelope else {
                return Err(Denial::InvalidBody);
            };
            *plain = p;
            *html = h;
            return result;
        }
        Body::Protected { reason, original } => (*reason, *original, None),
        Body::Wrapped {
            reason,
            notice,
            original,
        } => {
            if wraps == 0 || notice.is_empty() {
                return Err(Denial::InvalidBody);
            }
            (*reason, *original, Some(notice.as_str()))
        }
    };
    if original.is_empty() {
        return Err(Denial::InvalidBody);
    }
    let new_wrap = existing.is_none() && relay.fallback == Fallback::Wrap;
    let depth = if new_wrap {
        wraps
            .checked_add(1)
            .filter(|n| *n <= policy.max_wraps)
            .ok_or(Denial::WrapLimit)?
    } else {
        wraps
    };
    let budget = policy
        .max_body_bytes
        .checked_sub(original.len())
        .filter(|n| *n > 0)
        .ok_or(Denial::BodyLimit)?;
    let mut notice = String::new();
    if let Some(previous) = existing {
        if previous.len() > budget {
            return Err(Denial::BodyLimit);
        }
        notice
            .try_reserve_exact(previous.len())
            .map_err(|_| Denial::Capacity)?;
        notice.push_str(previous);
    }
    // Even Ignore must pass HTML, size and marker checks. Never expose the
    // protected bytes to the renderer. Only a new outer envelope costs a wrap.
    let mut envelope = Envelope::Clear {
        plain: Some(notice),
        html: None,
    };
    let result = render(&mut envelope, relay, budget)?;
    match relay.fallback {
        Fallback::Reject => Err(Denial::Rejected(reason)),
        Fallback::Ignore => Ok(Outcome::Ignored(reason)),
        Fallback::Wrap => {
            let Envelope::Clear {
                plain: Some(notice),
                ..
            } = envelope
            else {
                return Err(Denial::InvalidBody);
            };
            *body = Body::Wrapped {
                reason,
                notice,
                original,
            };
            delivery.wraps = Some(depth);
            Ok(if new_wrap {
                Outcome::Wrapped(reason)
            } else {
                result
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Outcome::*;
    use Protection::DkimPreserve;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 42,
        generation: Generation(3),
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
        policy: Some(Policy::MAX),
    };
    const RELAY: Relay<'static> = Relay {
        binding: BINDING,
        rule_id: 31,
        scope: Scope {
            tenant_id: 7,
            message_id: [9; 16],
        },
        tenant: &Tenant {
            tenant_id: 7,
            marker_key: &[8; 32],
        },
        template: "<p>条款 &amp; <b>notice</b><br>End</p>",
        placement: Placement::Append,
        fallback: Fallback::Reject,
    };
    static WIRE: &[u8] = b"Signed: \xff\r\n\r\n\x00private";

    fn delivery(body: Body<'static>) -> Delivery<'static> {
        Delivery {
            message: Message {
                scope: RELAY.scope,
                body,
            },
            wraps: Some(0),
        }
    }

    fn clear() -> Delivery<'static> {
        delivery(Body::Clear {
            plain: Some("body".into()),
            html: Some("<p>body</p>".into()),
        })
    }

    fn signed() -> Delivery<'static> {
        delivery(Body::Protected {
            reason: DkimPreserve,
            original: WIRE,
        })
    }

    fn run(
        guard: &mut Guard,
        live: &Snapshot,
        relay: Relay<'_>,
        mail: &mut Delivery<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        guard.apply_with(live, relay, mail, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    fn limits(policy: Policy) -> Snapshot {
        Snapshot {
            policy: Some(policy),
            ..LIVE
        }
    }

    #[test]
    fn renders_both_alternatives_once_and_checks_exact_utf8_and_total_limits() -> Result<(), Denial>
    {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut mail = clear();
        let exact = Policy {
            max_disclaimer_bytes: RELAY.template.len(),
            ..Policy::MAX
        };
        assert_eq!(
            run(&mut guard, &limits(exact), RELAY, &mut mail, 0),
            Ok(Inserted)
        );
        let Body::Clear {
            plain: Some(p),
            html: Some(h),
        } = &mail.message.body
        else {
            return Err(InvalidBody);
        };
        assert!(
            p.starts_with("body\r\n[setjoin-disclaimer:") && p.ends_with("条款 & notice\r\nEnd")
        );
        assert!(
            h.starts_with("<p>body</p><!--")
                && h.ends_with(&format!("<div>{}</div>", RELAY.template))
        );
        let total = p.len() + h.len();
        let mut bad = clear();
        bad.message.body = Body::Clear {
            plain: Some("fresh".into()),
            html: Some(h.replace("notice", "edited")),
        };
        assert_eq!(
            run(&mut guard, &LIVE, RELAY, &mut bad, 0),
            Err(ConflictingMarker)
        );
        assert!(matches!(&bad.message.body, Body::Clear {plain: Some(s), ..} if s == "fresh"));
        let again = Relay {
            placement: Placement::Prepend,
            ..RELAY
        };
        let budget = |max_body_bytes| {
            limits(Policy {
                max_body_bytes,
                ..exact
            })
        };
        assert_eq!(
            run(&mut guard, &budget(total), again, &mut mail, 0),
            Ok(AlreadyPresent)
        );
        assert_eq!(
            run(&mut guard, &budget(total - 1), RELAY, &mut mail, 0),
            Err(BodyLimit)
        );
        let smaller = limits(Policy {
            max_disclaimer_bytes: RELAY.template.len() - 1,
            ..exact
        });
        assert_eq!(
            run(&mut guard, &smaller, RELAY, &mut mail, 1),
            Err(DisclaimerLimit)
        );
        assert_eq!(
            run(&mut guard, &LIVE, RELAY, &mut clear(), 2),
            Err(DisclaimerLimit)
        );
        let full = "é".repeat(MAX_DISCLAIMER_BYTES / 2);
        let mut other = Guard::new(BINDING, Policy::MAX)?;
        assert_eq!(
            run(
                &mut other,
                &LIVE,
                Relay {
                    template: &full,
                    ..RELAY
                },
                &mut clear(),
                0
            ),
            Ok(Inserted)
        );
        assert_eq!(
            validate_template(&(full + "!"), MAX_DISCLAIMER_BYTES),
            Err(DisclaimerLimit)
        );
        Ok(())
    }

    #[test]
    fn closed_html_grammar_and_text_bans_apply_before_any_fallback() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for template in [
            "",
            " ",
            "<br>",
            "<b>oops</i>",
            "<Script>run()</ScRipt>",
            "<style>p{}</style>",
            "<StYle><!-- </style><b>hidden</b> --></STYLE>",
            "<style><!-- harmless-looking --></style>",
            "<IFRAME src=x></iframe>",
            "<svg/onload=x>",
            "<b oNclick = 'x'>x</b>",
            "<p style='color:red'>x</p>",
            "<!--conditional-->",
            "<a href='java&#x73;cript:run'>x</a>",
            "<img src='data:image/png,x'>",
            "onload=x",
            "notice<br>OnLoad=x",
            "on<span>click</span> = x",
            "Text ONpointerOver = x",
            "JaVaScRiPt:run",
            "j a v a <b>script</b> :x",
            "DATA:image/png;base64,x",
            "da<span>ta</span>:x",
            "data&colon;x",
            "x&nbsp;y",
            "x&#12;y",
            "SETJOIN-disclaimer:v1:31",
        ] {
            for fallback in [Fallback::Reject, Fallback::Ignore, Fallback::Wrap] {
                let relay = Relay {
                    template,
                    fallback,
                    ..RELAY
                };
                let mut mail = signed();
                assert_eq!(
                    run(&mut guard, &LIVE, relay, &mut mail, 0),
                    Err(InvalidTemplate)
                );
                assert!(mail.message.body == signed().message.body);
                assert_eq!(mail.wraps, Some(0));
            }
            let mut mail = clear();
            assert_eq!(
                run(&mut guard, &LIVE, Relay { template, ..RELAY }, &mut mail, 0),
                Err(InvalidTemplate)
            );
            assert!(mail.message.body == clear().message.body);
        }
        Ok(())
    }

    #[test]
    fn controls_whitespace_and_invisibles_are_never_template_text() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert_eq!(
                validate_template(&format!("x{c}y"), 64),
                Err(InvalidTemplate)
            );
        }
    }

    #[test]
    fn dkim_preservation_and_wrap_history_are_explicit_and_atomic() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut mail = signed();
        let live = limits(Policy {
            max_wraps: 1,
            ..Policy::MAX
        });
        let wrap = Relay {
            fallback: Fallback::Wrap,
            ..RELAY
        };
        let ignore = Relay {
            fallback: Fallback::Ignore,
            ..RELAY
        };
        assert_eq!(
            run(&mut guard, &live, RELAY, &mut mail, 0),
            Err(Rejected(DkimPreserve))
        );
        assert_eq!(
            run(&mut guard, &live, ignore, &mut mail, 0),
            Ok(Ignored(DkimPreserve))
        );
        assert!(mail.message.body == signed().message.body);
        for depth in [None, Some(1), Some(2), Some(usize::MAX)] {
            mail.wraps = depth;
            assert_eq!(run(&mut guard, &LIVE, wrap, &mut mail, 0), Err(WrapLimit));
            assert_eq!(mail.wraps, depth);
            assert!(mail.message.body == signed().message.body);
        }
        mail.wraps = Some(0);
        assert_eq!(
            run(&mut guard, &LIVE, wrap, &mut mail, 0),
            Ok(Wrapped(DkimPreserve))
        );
        assert_eq!(
            run(&mut guard, &LIVE, wrap, &mut mail, 1),
            Ok(AlreadyPresent)
        );
        assert_eq!(mail.wraps, Some(1));
        let Body::Wrapped {
            original,
            notice,
            reason,
        } = &mail.message.body
        else {
            return Err(InvalidBody);
        };
        assert_eq!(*reason, DkimPreserve);
        assert!(std::ptr::eq(*original, WIRE));
        assert!(notice.ends_with("条款 & notice\r\nEnd"));
        let small = limits(Policy {
            max_body_bytes: WIRE.len() + notice.len() - 1,
            ..Policy::MAX
        });
        assert_eq!(run(&mut guard, &small, wrap, &mut mail, 1), Err(BodyLimit));
        let mut fresh = signed();
        assert_eq!(run(&mut guard, &LIVE, wrap, &mut fresh, 1), Err(BodyLimit));
        assert_eq!(fresh.wraps, Some(0));
        assert!(fresh.message.body == signed().message.body);
        assert_eq!(
            run(&mut guard, &LIVE, ignore, &mut delivery(Body::Unknown), 1),
            Err(UnknownProtection)
        );
        Ok(())
    }

    #[test]
    fn binding_precedes_latches_and_matching_fences_survive_bad_attempts() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut mail = clear();
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                ruleset_id: -1,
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
                ruleset_id: 1,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            assert_eq!(
                guard.observe(&Snapshot { binding, ..revoked }),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(&LIVE), Ok(()));
        }

        let disabled = Snapshot {
            state: Some(State::Disabled),
            policy: None,
            ..LIVE
        };
        assert_eq!(
            guard.apply_with(&disabled, RELAY, &mut mail, -1, |_| Err(Forbidden)),
            Err(Disabled)
        );
        assert_eq!(
            run(&mut guard, &LIVE, RELAY, &mut mail, i64::MAX),
            Err(Disabled)
        );
        let foreign = Binding {
            ruleset_id: 1,
            ..BINDING
        };
        assert_eq!(
            guard.observe(&Snapshot {
                binding: foreign,
                ..LIVE
            }),
            Err(InvalidBinding)
        );
        assert_eq!(
            run(
                &mut guard,
                &revoked,
                Relay {
                    binding: foreign,
                    ..RELAY
                },
                &mut mail,
                -1
            ),
            Err(InvalidBinding)
        );
        assert_eq!(guard.observe(&LIVE), Err(Revoked));
        assert_eq!(
            guard.observe(&Snapshot {
                locked: true,
                ..revoked
            }),
            Err(Locked)
        );
        assert_eq!(
            guard.observe(&Snapshot {
                immutable: true,
                ..revoked
            }),
            Err(Immutable)
        );
        assert_eq!(
            guard.observe(&Snapshot {
                legal_hold: true,
                ..revoked
            }),
            Err(LegalHold)
        );
        assert_eq!(
            run(
                &mut guard,
                &Snapshot {
                    state: None,
                    ..LIVE
                },
                RELAY,
                &mut mail,
                -1
            ),
            Err(LegalHold)
        );
        assert!(mail.message.body == clear().message.body);
        Ok(())
    }

    #[test]
    fn bad_scope_clock_or_policy_cannot_poison_the_floor() -> Result<(), Denial> {
        let ceiling = Policy {
            max_disclaimer_bytes: 100,
            max_body_bytes: 1024,
            max_wraps: 2,
        };
        let mut guard = Guard::new(BINDING, ceiling)?;
        let mut mail = clear();
        for relay in [
            Relay {
                rule_id: 0,
                ..RELAY
            },
            Relay {
                scope: Scope {
                    message_id: [0; 16],
                    ..RELAY.scope
                },
                ..RELAY
            },
            Relay {
                scope: Scope {
                    tenant_id: 8,
                    ..RELAY.scope
                },
                ..RELAY
            },
            Relay {
                tenant: &Tenant {
                    tenant_id: 8,
                    ..*RELAY.tenant
                },
                ..RELAY
            },
            Relay {
                tenant: &Tenant {
                    marker_key: &[0; 32],
                    ..*RELAY.tenant
                },
                ..RELAY
            },
        ] {
            assert_eq!(
                run(&mut guard, &LIVE, relay, &mut mail, 20),
                Err(InvalidBinding)
            );
        }
        let valid = limits(ceiling);
        let tight = Policy {
            max_disclaimer_bytes: 1,
            max_body_bytes: 1,
            max_wraps: 1,
        };
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                run(&mut guard, &limits(tight), RELAY, &mut mail, now),
                Err(InvalidClock)
            );
        }
        for state in [None, Some(State::Quarantined)] {
            assert_eq!(
                run(
                    &mut guard,
                    &Snapshot { state, ..valid },
                    RELAY,
                    &mut mail,
                    20
                ),
                Err(NotEnabled)
            );
        }
        for policy in [
            None,
            Some(Policy::MAX),
            Some(Policy {
                max_disclaimer_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_disclaimer_bytes: 101,
                ..tight
            }),
            Some(Policy {
                max_body_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_body_bytes: 1025,
                ..tight
            }),
            Some(Policy {
                max_wraps: 0,
                ..tight
            }),
            Some(Policy {
                max_wraps: 3,
                ..tight
            }),
        ] {
            assert_eq!(
                run(
                    &mut guard,
                    &Snapshot { policy, ..LIVE },
                    RELAY,
                    &mut mail,
                    20
                ),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_disclaimer_bytes: usize::MAX,
                ..tight
            },
            Policy {
                max_body_bytes: usize::MAX,
                ..tight
            },
            Policy {
                max_wraps: usize::MAX,
                ..tight
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
        }
        assert_eq!(
            guard.apply_with(&limits(tight), RELAY, &mut mail, 20, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, None);
        assert_eq!(guard.held_floor, ceiling);
        assert_eq!(run(&mut guard, &valid, RELAY, &mut mail, 1), Ok(Inserted));
        assert_eq!(
            run(&mut guard, &valid, RELAY, &mut mail, 0),
            Err(InvalidClock)
        );
        assert_eq!(
            run(&mut guard, &LIVE, RELAY, &mut mail, 20),
            Err(InvalidPolicy)
        );
        assert_eq!(
            run(&mut guard, &valid, RELAY, &mut mail, 2),
            Ok(AlreadyPresent)
        );
        Ok(())
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn exact_system_permissions_match_canonical_perm_classes() {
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
    fn only_direct_tenant_pipeline_grants_with_enforced_system_sod() {
        let actor = (ActorId::new(4).unwrap(), Generation(1));
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        let check = |access: Access<'_>| access.require_direct_user(7, |_| false);
        assert_eq!(check(a), Ok(()));
        assert_eq!(
            check(Access {
                permissions: &set(SYSTEM_PERMISSIONS),
                ..a
            }),
            Ok(())
        );
        let stale = (actor.0, Generation(0));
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
            let access = Access {
                roles,
                admin_scope,
                ..a
            };
            assert_eq!(check(access), Err(Forbidden));
            assert_eq!(
                access.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(())
            );
        }
    }

    #[test]
    fn diagnostics_are_closed_codes_only() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let relay = Relay {
            template: "<b>private-rule person@example.invalid</b>",
            ..RELAY
        };
        let result = run(&mut guard, &LIVE, relay, &mut signed(), 0);
        assert_eq!(format!("{result:?}"), "Err(Rejected(DkimPreserve))");
        Ok(())
    }
}
