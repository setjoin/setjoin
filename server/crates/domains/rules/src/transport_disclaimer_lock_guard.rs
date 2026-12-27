//! Final mandatory outbound edit for one trusted rule generation. Serialize
//! observations and deliveries through the same guard. Persist its fences and
//! replay state with the resulting mail. Any denial stops delivery.
//!
//! Supply server-assigned delivery IDs and immutable deadlines, never headers.
//! The MIME owner verifies editable UTF-8 alternatives and safe, visible HTML
//! boundaries, checks final wire size and signs without further body edits.
//! A new template or tenant marker key requires a new generation.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::disclaimer_idempotence::Placement;
use crate::disclaimer_idempotence::{self as marker, Disclaimer, Envelope, MarkerScope};
pub use crate::transport_disclaimer_cap_guard::{
    Binding, Body, Message, Scope, Tenant, MAX_BODY_BYTES, MAX_DISCLAIMER_BYTES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_REPLAYS: usize = 4096;

/// Injection is mandatory for the entire generation. Live policy can only
/// narrow the approved placements and byte limits.
#[derive(Clone, Copy)]
pub struct Policy {
    /// SHA-256 of the exact approved single-line UTF-8 HTML fragment.
    pub template_sha256: [u8; 32],
    pub max_disclaimer_bytes: usize,
    /// Combined decoded alternatives including separators, wrappers and markers.
    pub max_body_bytes: usize,
    pub allow_append: bool,
    pub allow_prepend: bool,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if digest(self.template_sha256) == digest([0; 32])
            || !(1..=MAX_DISCLAIMER_BYTES).contains(&self.max_disclaimer_bytes)
            || !(1..=MAX_BODY_BYTES).contains(&self.max_body_bytes)
            || !(self.allow_append || self.allow_prepend)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self, ceiling: Self) -> Result<Self, Denial> {
        live.validate()?;
        if digest(live.template_sha256) != digest(self.template_sha256)
            || live.max_disclaimer_bytes > ceiling.max_disclaimer_bytes
            || live.max_body_bytes > ceiling.max_body_bytes
            || (live.allow_append && !ceiling.allow_append)
            || (live.allow_prepend && !ceiling.allow_prepend)
        {
            return Err(Denial::InvalidPolicy);
        }
        let next = Self {
            max_disclaimer_bytes: self.max_disclaimer_bytes.min(live.max_disclaimer_bytes),
            max_body_bytes: self.max_body_bytes.min(live.max_body_bytes),
            allow_append: self.allow_append && live.allow_append,
            allow_prepend: self.allow_prepend && live.allow_prepend,
            ..self
        };
        next.validate()?;
        Ok(next)
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
}

/// Classify skips, exceptions and ignore-on-error fallbacks as Bypass.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Inject {
        template: &'a str,
        placement: Placement,
    },
    Remove,
    Bypass,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub scope: Scope,
    /// Exclusive UTC Unix seconds, fixed for the lifetime of this delivery.
    pub expires_at: i64,
    pub action: Action<'a>,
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
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Mandatory,
    PlacementDenied,
    InvalidTemplate,
    TemplateMismatch,
    DisclaimerLimit,
    BodyLimit,
    InvalidBody,
    ConflictingMarker,
    ReplayConflict,
    Capacity,
}

// Exact system column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test below checks both directions.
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

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            // An unrelated unrestricted assignment cannot widen an OU grant.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_pipeline
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Replay {
    expires_at: i64,
    placement: Placement,
    body: CtOutput<Sha256>,
}

pub struct Guard<'a> {
    binding: Binding,
    marker_key: &'a [u8; 32],
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    replay: HashMap<[u8; 16], Replay>,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, ceiling: Policy, tenant: &Tenant<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.rule_id <= 0
            || binding.generation == Generation(0)
            || tenant.tenant_id != binding.tenant_id
            || digest(*tenant.marker_key) == digest([0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate()?;
        Ok(Self {
            binding,
            marker_key: tenant.marker_key,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            replay: HashMap::new(),
        })
    }

    /// Clockless lifecycle evidence may only escalate a matching terminal stop.
    /// Quarantine is reversible and visible only after authorization.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals from one admission and trusted UTC Unix
    /// seconds on every pass. Only an exact retry may reuse a delivery ID.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request<'_>,
        message: &mut Message<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.apply_with(live, request, message, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global_pipeline: admin.global_any(&PIPELINE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant)
        })
    }

    fn apply_with(
        &mut self,
        live: &Snapshot,
        request: Request<'_>,
        message: &mut Message<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Outcome, Denial> {
        if request.binding != self.binding
            || request.scope.tenant_id != self.binding.tenant_id
            || request.scope != message.scope
            || request.scope.message_id == [0; 16]
        {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let live_policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.intersect(live_policy, self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || now < self.last_now
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidClock);
        }
        // Valid restrictions survive even a refused edit. An invalid snapshot
        // or clock cannot change limits or evict an unexpired replay record.
        self.held_floor = floor;
        if now > self.last_now {
            self.last_now = now;
            self.replay.retain(|_, record| record.expires_at > now);
        }

        let Action::Inject {
            template,
            placement,
        } = request.action
        else {
            return Err(Denial::Mandatory);
        };
        let allowed = match placement {
            Placement::Append => floor.allow_append,
            Placement::Prepend => floor.allow_prepend,
        };
        if !allowed {
            return Err(Denial::PlacementDenied);
        }
        validate_template(template, floor)?;
        let Body::Clear { plain, html } = &mut message.body else {
            return Err(Denial::InvalidBody);
        };
        let parts = [plain.as_deref(), html.as_deref()];
        let mut remaining = floor.max_body_bytes;
        for part in parts.into_iter().flatten() {
            remaining = remaining.checked_sub(part.len()).ok_or(Denial::BodyLimit)?;
        }

        let id = request.scope.message_id;
        if let Some(record) = self.replay.get(&id) {
            if record.expires_at != request.expires_at
                || record.placement != placement
                || record.body != body_digest(parts)?
            {
                return Err(Denial::ReplayConflict);
            }
            return Ok(Outcome::AlreadyPresent);
        }
        if self.replay.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replay.try_reserve(1).map_err(|_| Denial::Capacity)?;

        let rule = Disclaimer {
            rule_id: self.binding.rule_id,
            placement,
            plain: None,
            html: Some(template),
        };
        let scope = MarkerScope {
            key: self.marker_key,
            message_id: id,
        };
        let candidate = render(parts, rule, &scope, floor.max_body_bytes)?;
        let Envelope::Clear {
            plain: next_plain,
            html: next_html,
        } = candidate
        else {
            return Err(Denial::InvalidBody);
        };
        let body = body_digest([next_plain.as_deref(), next_html.as_deref()])?;
        self.replay.insert(
            id,
            Replay {
                expires_at: request.expires_at,
                placement,
                body,
            },
        );
        *plain = next_plain;
        *html = next_html;
        Ok(Outcome::Inserted)
    }
}

// Stage both alternatives until the final digest is available. A new
// delivery may carry earlier rules' markers, never its own prior edit.
fn render(
    [plain, html]: [Option<&str>; 2],
    rule: Disclaimer<'_>,
    scope: &MarkerScope<'_>,
    limit: usize,
) -> Result<Envelope, Denial> {
    let mut candidate = Envelope::Clear {
        plain: stage(plain, rule.rule_id)?,
        html: stage(html, rule.rule_id)?,
    };
    match marker::apply(&mut candidate, rule, scope, limit) {
        Ok(marker::Outcome::Inserted) => Ok(candidate),
        Ok(marker::Outcome::AlreadyPresent) | Err(marker::Error::ConflictingMarker) => {
            Err(Denial::ConflictingMarker)
        }
        Ok(marker::Outcome::Preserved) | Err(marker::Error::InvalidBody) => {
            Err(Denial::InvalidBody)
        }
        Err(marker::Error::InvalidScope | marker::Error::InvalidRule) => {
            Err(Denial::InvalidBinding)
        }
        Err(marker::Error::InvalidHtml | marker::Error::InvalidDisclaimer) => {
            Err(Denial::InvalidTemplate)
        }
        Err(marker::Error::Limit) => Err(Denial::BodyLimit),
    }
}

fn stage(part: Option<&str>, rule_id: i64) -> Result<Option<String>, Denial> {
    let Some(text) = part else { return Ok(None) };
    if text.split("setjoin-disclaimer:v1:").skip(1).any(|tail| {
        tail.split_once(':')
            .is_some_and(|(id, _)| id.parse::<i64>() == Ok(rule_id))
    }) {
        return Err(Denial::ConflictingMarker);
    }
    let mut copy = String::new();
    copy.try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    copy.push_str(text);
    Ok(Some(copy))
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

// Frame each alternative independently, distinguishing absent from empty.
fn body_digest(parts: [Option<&str>; 2]) -> Result<CtOutput<Sha256>, Denial> {
    let mut hash = Sha256::new();
    for part in parts {
        match part {
            None => hash.update([0]),
            Some(text) => {
                hash.update([1]);
                hash.update(
                    u64::try_from(text.len())
                        .map_err(|_| Denial::BodyLimit)?
                        .to_be_bytes(),
                );
                hash.update(text.as_bytes());
            }
        }
    }
    let pin = CtOutput::new(hash.finalize());
    if pin == digest([0; 32]) {
        return Err(Denial::InvalidBody);
    }
    Ok(pin)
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

// The shared renderer accepts only balanced formatting tags without
// attributes and a closed entity list. Screen the visible text separately
// so inline formatting cannot split an event assignment or script scheme.
fn validate_template(template: &str, floor: Policy) -> Result<(), Denial> {
    if template.len() > floor.max_disclaimer_bytes {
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
    if event_assignment(&view) {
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
    let pin = CtOutput::new(Sha256::digest(template.as_bytes()));
    if pin == digest([0; 32]) || pin != digest(floor.template_sha256) {
        return Err(Denial::TemplateMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Outcome::*;
    use Placement::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(3),
    };
    const TENANT: Tenant<'static> = Tenant {
        tenant_id: 7,
        marker_key: &[9; 32],
    };
    const TEMPLATE: &str = "<p>Legal &amp; <b>条款</b></p>";
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        scope: Scope {
            tenant_id: 7,
            message_id: [1; 16],
        },
        expires_at: 100,
        action: Action::Inject {
            template: TEMPLATE,
            placement: Append,
        },
    };

    fn policy(template: &str) -> Policy {
        Policy {
            template_sha256: Sha256::digest(template.as_bytes()).into(),
            max_disclaimer_bytes: MAX_DISCLAIMER_BYTES,
            max_body_bytes: MAX_BODY_BYTES,
            allow_append: true,
            allow_prepend: true,
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            disabled: false,
            revoked: false,
            quarantined: false,
            policy: Some(policy(TEMPLATE)),
        }
    }

    fn guard() -> Guard<'static> {
        Guard::new(BINDING, policy(TEMPLATE), &TENANT).unwrap()
    }

    fn mail() -> Message<'static> {
        Message {
            scope: REQUEST.scope,
            body: Body::Clear {
                plain: Some("body".into()),
                html: Some("<p>body</p>".into()),
            },
        }
    }

    fn run(
        guard: &mut Guard<'_>,
        live: Snapshot,
        request: Request<'_>,
        message: &mut Message<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        guard.apply_with(&live, request, message, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_stops() {
        let mut g = guard();
        let stop = Snapshot {
            legal_hold: true,
            quarantined: true,
            ..live()
        };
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
                Guard::new(binding, policy(TEMPLATE), &TENANT),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 32,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let request = Request { binding, ..REQUEST };
            let foreign = Snapshot { binding, ..stop };
            assert_eq!(g.observe(&foreign), Err(InvalidBinding));
            assert_eq!(
                run(&mut g, stop, request, &mut mail(), 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(&live()), Ok(()));
            let mut stopped = guard();
            assert_eq!(stopped.observe(&stop), Err(LegalHold));
            assert_eq!(
                run(&mut stopped, live(), request, &mut mail(), 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                run(&mut stopped, foreign, REQUEST, &mut mail(), 0),
                Err(InvalidBinding)
            );
        }
        let mut other = mail();
        other.scope.message_id = [2; 16];
        assert_eq!(
            run(&mut g, stop, REQUEST, &mut other, 0),
            Err(InvalidBinding)
        );
        assert_eq!(g.observe(&live()), Ok(()));
    }

    #[test]
    fn clockless_stops_escalate_before_grants() {
        let mut g = guard();
        let mut evidence = Snapshot {
            policy: None,
            revoked: true,
            ..live()
        };
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => evidence.disabled = true,
                Compromised => evidence.compromised = true,
                Locked => evidence.locked = true,
                Immutable => evidence.immutable = true,
                LegalHold => evidence.legal_hold = true,
                _ => {}
            }
            assert_eq!(
                g.apply_with(&evidence, REQUEST, &mut mail(), i64::MAX, |_| Err(
                    Forbidden
                )),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
        }
    }

    #[test]
    fn grants_precede_quarantine_clock_policy_and_mail_on_every_pass() {
        let mut g = guard();
        let quarantined = Snapshot {
            quarantined: true,
            policy: None,
            ..live()
        };
        let mut m = mail();
        for snapshot in [
            quarantined,
            Snapshot {
                policy: None,
                ..live()
            },
            live(),
        ] {
            assert_eq!(
                g.apply_with(&snapshot, REQUEST, &mut m, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            run(&mut g, quarantined, REQUEST, &mut m, 0),
            Err(Quarantined)
        );
        assert_eq!(run(&mut g, live(), REQUEST, &mut m, 0), Ok(Inserted));
        assert_eq!(
            g.apply_with(&live(), REQUEST, &mut m, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn exact_system_column_and_direct_single_tenant_role() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());

        let user = (ActorId::new(1).unwrap(), Generation(2));
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            global_pipeline: false,
            classes: Some(&BTreeSet::from(["system".into()])),
            permissions: &BTreeSet::from(["mail.pipeline".into()]),
        };
        assert_eq!(access.require_direct_user(7), Ok(()));
        let all = system.into_iter().map(str::to_owned).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access
            }
            .require_direct_user(7),
            Ok(())
        );
        let zero = (user.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..access
            },
            Access {
                admin: (user.0, Generation(3)),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global_pipeline: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["system".into(), "security".into()])),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["mail.pipeline".into(), "users.impersonate".into()]),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["mail.pipeline".into(), "audit.read".into()]),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_either_cap_or_placement() {
        let mut g = guard();
        let tight = Policy {
            max_disclaimer_bytes: TEMPLATE.len(),
            max_body_bytes: 20,
            allow_append: false,
            ..policy(TEMPLATE)
        };
        let mut m = mail();
        let limits = Snapshot {
            policy: Some(tight),
            ..live()
        };
        assert_eq!(
            run(&mut g, limits, REQUEST, &mut m, 0),
            Err(PlacementDenied)
        );
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut m, 1),
            Err(PlacementDenied)
        );
        let prepend = Request {
            action: Action::Inject {
                template: TEMPLATE,
                placement: Prepend,
            },
            ..REQUEST
        };
        assert_eq!(run(&mut g, live(), prepend, &mut m, 2), Err(BodyLimit));
        let smaller = Policy {
            max_disclaimer_bytes: TEMPLATE.len() - 1,
            ..tight
        };
        let limits = Snapshot {
            policy: Some(smaller),
            ..live()
        };
        assert_eq!(
            run(&mut g, limits, prepend, &mut m, 3),
            Err(DisclaimerLimit)
        );
        assert_eq!(
            run(&mut g, live(), prepend, &mut m, 4),
            Err(DisclaimerLimit)
        );
        assert!(g.replay.is_empty());
        assert!(m.body == mail().body);
    }

    #[test]
    fn disjoint_intersection_invalid_pins_and_bad_clocks_cannot_poison_state() {
        let mut g = guard();
        let mut m = mail();
        let ceiling = policy(TEMPLATE);
        let append = Policy {
            allow_prepend: false,
            ..ceiling
        };
        let limits = Snapshot {
            policy: Some(append),
            ..live()
        };
        assert_eq!(run(&mut g, limits, REQUEST, &mut m, 10), Ok(Inserted));
        let later = Request {
            expires_at: 300,
            ..REQUEST
        };
        for bad in [
            None,
            Some(Policy {
                allow_append: false,
                max_body_bytes: 1,
                ..ceiling
            }),
            Some(Policy {
                allow_append: false,
                allow_prepend: false,
                ..ceiling
            }),
            Some(Policy {
                max_disclaimer_bytes: 0,
                ..ceiling
            }),
            Some(Policy {
                max_body_bytes: usize::MAX,
                ..ceiling
            }),
            Some(Policy {
                template_sha256: [0; 32],
                ..ceiling
            }),
            Some(policy("different")),
        ] {
            let invalid = Snapshot {
                policy: bad,
                ..live()
            };
            assert_eq!(run(&mut g, invalid, later, &mut m, 200), Err(InvalidPolicy));
            assert_eq!(g.replay.len(), 1);
            assert_eq!(g.last_now, 10);
            assert_eq!(g.held_floor.max_body_bytes, MAX_BODY_BYTES);
            assert!(g.held_floor.allow_append && !g.held_floor.allow_prepend);
        }
        let tiny = Snapshot {
            policy: Some(Policy {
                max_body_bytes: 1,
                ..ceiling
            }),
            ..live()
        };
        for now in [-1, 9, 100, i64::MAX] {
            assert_eq!(run(&mut g, tiny, REQUEST, &mut m, now), Err(InvalidClock));
        }
        assert_eq!(
            run(
                &mut g,
                tiny,
                Request {
                    expires_at: i64::MAX,
                    ..REQUEST
                },
                &mut m,
                20
            ),
            Err(InvalidClock)
        );
        assert_eq!(run(&mut g, live(), REQUEST, &mut m, 10), Ok(AlreadyPresent));
    }

    #[test]
    fn zero_pins_substitution_and_active_or_invisible_templates_fail_closed() {
        let empty = Policy {
            template_sha256: [0; 32],
            ..policy(TEMPLATE)
        };
        assert!(matches!(
            Guard::new(BINDING, empty, &TENANT),
            Err(InvalidPolicy)
        ));
        let no_key = Tenant {
            marker_key: &[0; 32],
            ..TENANT
        };
        assert!(matches!(
            Guard::new(BINDING, policy(TEMPLATE), &no_key),
            Err(InvalidBinding)
        ));
        let mut g = guard();
        let swapped = Request {
            action: Action::Inject {
                template: "other",
                placement: Append,
            },
            ..REQUEST
        };
        assert_eq!(
            run(&mut g, live(), swapped, &mut mail(), 1),
            Err(TemplateMismatch)
        );

        // Pin each unsafe input itself so rejection cannot rely on a mismatch.
        let reject = |template: &str| {
            let p = policy(template);
            let mut g = Guard::new(BINDING, p, &TENANT).unwrap();
            let request = Request {
                action: Action::Inject {
                    template,
                    placement: Append,
                },
                ..REQUEST
            };
            let mut m = mail();
            assert_eq!(
                run(
                    &mut g,
                    Snapshot {
                        policy: Some(p),
                        ..live()
                    },
                    request,
                    &mut m,
                    0
                ),
                Err(InvalidTemplate)
            );
            assert!(m.body == mail().body);
            assert!(g.replay.is_empty());
        };
        for text in [
            "",
            "  ",
            "<br>",
            "<ScRiPt>text</sCRipt>",
            "<b onLoad=x>text</b>",
            "o<b>n</b>click = x",
            "jAva<b>script</b>:x",
            "java script :x",
            "<a href='javascript:x'>link</a>",
            "<!--text-->",
            "a&nbsp;b",
            "a&#12;b",
            "<div hidden>text</div>",
            "a&#xFE0F;b",
        ] {
            reject(text);
        }
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2003}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(&format!("a{ch}b"));
        }
    }

    #[test]
    fn both_alternatives_are_mandatory_and_exact_retries_cannot_strip_or_move_them() {
        let mut g = guard();
        let mut m = mail();
        for action in [Action::Remove, Action::Bypass] {
            let request = Request { action, ..REQUEST };
            assert_eq!(run(&mut g, live(), request, &mut m, 0), Err(Mandatory));
        }
        assert_eq!(run(&mut g, live(), REQUEST, &mut m, 0), Ok(Inserted));
        let Body::Clear {
            plain: Some(p),
            html: Some(h),
        } = &m.body
        else {
            panic!()
        };
        assert!(p.ends_with("Legal & 条款"));
        assert!(h.ends_with(&format!("<div>{TEMPLATE}</div>")));
        let total = p.len() + h.len();
        let exact = Policy {
            max_disclaimer_bytes: TEMPLATE.len(),
            max_body_bytes: total,
            ..policy(TEMPLATE)
        };
        let limits = Snapshot {
            policy: Some(exact),
            ..live()
        };
        assert_eq!(
            run(&mut guard(), limits, REQUEST, &mut mail(), 0),
            Ok(Inserted)
        );
        let short = Snapshot {
            policy: Some(Policy {
                max_body_bytes: total - 1,
                ..exact
            }),
            ..live()
        };
        let mut fresh = mail();
        assert_eq!(
            run(&mut guard(), short, REQUEST, &mut fresh, 0),
            Err(BodyLimit)
        );
        assert!(fresh.body == mail().body);
        for body in [
            mail().body,
            Body::Clear {
                plain: Some(p.clone()),
                html: None,
            },
            Body::Clear {
                plain: Some(p.clone()),
                html: Some(h.replace("Legal", "Other")),
            },
            Body::Clear {
                plain: Some(h.clone()),
                html: Some(p.clone()),
            },
        ] {
            let mut modified = Message {
                scope: REQUEST.scope,
                body,
            };
            assert_eq!(
                run(&mut g, live(), REQUEST, &mut modified, 1),
                Err(ReplayConflict)
            );
        }
        assert_eq!(
            run(&mut guard(), live(), REQUEST, &mut m, 1),
            Err(ConflictingMarker)
        );
        assert_eq!(run(&mut g, limits, REQUEST, &mut m, 1), Ok(AlreadyPresent));
        assert_eq!(run(&mut g, short, REQUEST, &mut m, 1), Err(BodyLimit));
    }

    #[test]
    fn plain_only_prepend_has_closed_diagnostics_and_cannot_be_repositioned() {
        let mut g = guard();
        let mut m = Message {
            scope: REQUEST.scope,
            body: Body::Clear {
                plain: Some("private".into()),
                html: None,
            },
        };
        let request = Request {
            action: Action::Inject {
                template: TEMPLATE,
                placement: Prepend,
            },
            ..REQUEST
        };
        let inserted = run(&mut g, live(), request, &mut m, 0);
        assert_eq!(format!("{inserted:?}"), "Ok(Inserted)");
        assert!(matches!(&m.body, Body::Clear {plain: Some(p), html: None}
            if p.starts_with("[setjoin-disclaimer:") && p.ends_with("Legal & 条款\r\nprivate")));
        let moved = run(&mut g, live(), REQUEST, &mut m, 1);
        assert_eq!(format!("{moved:?}"), "Err(ReplayConflict)");
        assert_eq!(run(&mut g, live(), request, &mut m, 2), Ok(AlreadyPresent));
    }

    #[test]
    fn no_protection_fallback_or_partial_edit_after_conflict() {
        let mut g = guard();
        for body in [
            Body::Unknown,
            Body::Protected {
                reason: crate::disclaimer_inject_guard::Protection::DkimPreserve,
                original: b"opaque",
            },
            Body::Clear {
                plain: None,
                html: None,
            },
        ] {
            let mut m = Message {
                scope: REQUEST.scope,
                body,
            };
            assert_eq!(run(&mut g, live(), REQUEST, &mut m, 1), Err(InvalidBody));
        }
        let mut conflict = mail();
        if let Body::Clear { html, .. } = &mut conflict.body {
            *html = Some("setjoin-disclaimer:forged".into());
        }
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut conflict, 1),
            Err(ConflictingMarker)
        );
        assert!(matches!(&conflict.body, Body::Clear {plain: Some(p), ..} if p == "body"));
        assert!(g.replay.is_empty());
    }

    #[test]
    fn replay_deadlines_are_isolated_and_expired_capacity_is_reclaimed() {
        let mut g = guard();
        let mut first = mail();
        assert_eq!(run(&mut g, live(), REQUEST, &mut first, 1), Ok(Inserted));
        let extended = Request {
            expires_at: 200,
            ..REQUEST
        };
        assert_eq!(
            run(&mut g, live(), extended, &mut first, 1),
            Err(ReplayConflict)
        );
        for n in 1..MAX_REPLAYS {
            g.replay.insert(
                (n as u128).to_be_bytes(),
                Replay {
                    expires_at: 50,
                    placement: Append,
                    body: digest([2; 32]),
                },
            );
        }
        let mut other = mail();
        other.scope.message_id = [2; 16];
        let second = Request {
            scope: other.scope,
            ..extended
        };
        assert_eq!(run(&mut g, live(), second, &mut other, 49), Err(Capacity));
        assert!(other.body == mail().body);
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut first, 49),
            Ok(AlreadyPresent)
        );
        assert_eq!(run(&mut g, live(), second, &mut other, 50), Ok(Inserted));
        assert_eq!(g.replay.len(), 2);
        assert_eq!(
            run(&mut g, live(), second, &mut other, 100),
            Ok(AlreadyPresent)
        );
        assert_eq!(g.replay.len(), 1);
        assert!(g.replay.contains_key(&other.scope.message_id));
    }
}
