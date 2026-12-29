//! Offline append for a single editable UTF-8 MIME part. The MIME owner
//! verifies protection and a safe HTML insertion boundary, supplies the
//! server delivery identity, deadline and committed count, then checks wire
//! size and signs after all edits. Any denial stops delivery.
//!
//! Keep one Message across rules and one Guard per rule generation. Serialize
//! observations and retries with the edit. Never reconstruct a fresh message
//! from a retry or treat sender-controlled text as proof of prior application.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::MAX_ACTIONS as MAX_STACK;
pub use crate::transport_actions::BodyFormat;
pub use crate::transport_disclaimer_cap_guard::{
    Binding, Scope, MAX_BODY_BYTES, MAX_DISCLAIMER_BYTES,
};
pub use crate::transport_disclaimer_lock_guard::MAX_REPLAYS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    /// SHA-256 of the exact approved, expanded UTF-8 bytes.
    pub disclaimer_sha256: [u8; 32],
    pub max_disclaimer_bytes: usize,
    /// Includes existing content and separators.
    pub max_body_bytes: usize,
    /// Distinct notices across all rules on this delivery.
    pub max_stack: usize,
    pub allow_plain: bool,
    pub allow_html: bool,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if digest(self.disclaimer_sha256) == digest([0; 32])
            || !(1..=MAX_DISCLAIMER_BYTES).contains(&self.max_disclaimer_bytes)
            || !(1..=MAX_BODY_BYTES).contains(&self.max_body_bytes)
            || !(1..=MAX_STACK).contains(&self.max_stack)
            || !(self.allow_plain || self.allow_html)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self, ceiling: Self) -> Result<Self, Denial> {
        live.validate()?;
        if digest(live.disclaimer_sha256) != digest(self.disclaimer_sha256)
            || live.max_disclaimer_bytes > ceiling.max_disclaimer_bytes
            || live.max_body_bytes > ceiling.max_body_bytes
            || live.max_stack > ceiling.max_stack
            || (live.allow_plain && !ceiling.allow_plain)
            || (live.allow_html && !ceiling.allow_html)
        {
            return Err(Denial::InvalidPolicy);
        }
        let next = Self {
            max_disclaimer_bytes: self.max_disclaimer_bytes.min(live.max_disclaimer_bytes),
            max_body_bytes: self.max_body_bytes.min(live.max_body_bytes),
            max_stack: self.max_stack.min(live.max_stack),
            allow_plain: self.allow_plain && live.allow_plain,
            allow_html: self.allow_html && live.allow_html,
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

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub scope: Scope,
    /// Independently committed stack depth. Unknown history fails closed.
    pub applications: Option<usize>,
    pub disclaimer: &'a str,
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
    FormatDenied,
    InvalidDisclaimer,
    PinMismatch,
    InvalidHistory,
    StackLimit,
    DisclaimerLimit,
    BodyLimit,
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
    depth: usize,
    tail: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    replay: HashMap<[u8; 16], Replay>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate()?;
        Ok(Self {
            binding,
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
    /// seconds on every pass. Later rules may extend a delivery's stack.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request<'_>,
        message: &mut Message,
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
        message: &mut Message,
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

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.intersect(policy, self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || now < self.last_now
            || message.expires_at <= now
            || message.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidClock);
        }
        // No malformed policy or clock can relax a fence or expire a replay.
        // Valid restrictions survive subsequent content and inventory denials.
        self.held_floor = floor;
        if now > self.last_now {
            self.last_now = now;
            self.replay.retain(|_, record| record.expires_at > now);
        }

        let allowed = match message.format {
            BodyFormat::PlainText => floor.allow_plain,
            BodyFormat::Html => floor.allow_html,
        };
        if !allowed {
            return Err(Denial::FormatDenied);
        }
        let pin = validate_disclaimer(request.disclaimer, message.format, floor)?;
        let count = message.stack.len();
        if request.applications != Some(count) {
            return Err(Denial::InvalidHistory);
        }
        if message.body.len() > floor.max_body_bytes {
            return Err(Denial::BodyLimit);
        }
        if count > floor.max_stack {
            return Err(Denial::StackLimit);
        }

        let id = request.scope.message_id;
        // A shared notice binds every rule that accepted it, even across generations.
        let rule_id = self.binding.rule_id;
        let assigned = message.rule_stamps.get(&rule_id).copied();
        if assigned.is_some_and(|i| message.stack.get(i).is_none_or(|stamp| stamp.pin != pin)) {
            return Err(Denial::ReplayConflict);
        }
        if let Some(record) = self.replay.get_mut(&id) {
            let index = record.depth.checked_sub(1).ok_or(Denial::ReplayConflict)?;
            if assigned.is_none()
                || record.expires_at != message.expires_at
                || message
                    .stack
                    .get(index)
                    .is_none_or(|s| s.tail != record.tail)
            {
                return Err(Denial::ReplayConflict);
            }
            // The matching prefix already contained this generation's pinned
            // notice. Remember later appends without reserving a new slot.
            if count > record.depth {
                let last = message.stack.last().ok_or(Denial::InvalidHistory)?;
                record.tail = last.tail.clone();
                record.depth = count;
            }
            return Ok(Outcome::AlreadyPresent);
        }
        // A different rule can require the same exact notice. Changing a
        // rule's notice mid-delivery must never stack a second version.
        let present = message.stack.iter().position(|stamp| stamp.pin == pin);
        if present.is_none() && count >= floor.max_stack {
            return Err(Denial::StackLimit);
        }
        if self.replay.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replay.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if assigned.is_none() {
            if message.rule_stamps.len() >= crate::rule_eval_budget::MAX_RULES {
                return Err(Denial::Capacity);
            }
            message
                .rule_stamps
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
        }
        let (outcome, tail) = if present.is_some() {
            let last = message.stack.last().ok_or(Denial::InvalidHistory)?;
            (Outcome::AlreadyPresent, last.tail.clone())
        } else {
            let tail = message.append(request, pin, floor.max_body_bytes)?;
            (Outcome::Inserted, tail)
        };
        message
            .rule_stamps
            .insert(rule_id, present.unwrap_or(count));
        self.replay.insert(
            id,
            Replay {
                depth: message.stack.len(),
                tail,
                expires_at: message.expires_at,
            },
        );
        Ok(outcome)
    }
}

// Only append can mint stamps. No wire marker or caller-provided digest
// qualifies as evidence. Each link commits to the exact preceding stack.
struct Stamp {
    pin: CtOutput<Sha256>,
    tail: CtOutput<Sha256>,
}

pub struct Message {
    scope: Scope,
    format: BodyFormat,
    expires_at: i64,
    body: String,
    stack: Vec<Stamp>,
    rule_stamps: HashMap<i64, usize>,
}

impl Message {
    /// Only for a new delivery. The exclusive UTC Unix deadline is immutable.
    pub fn fresh(scope: Scope, format: BodyFormat, expires_at: i64, body: String) -> Self {
        Self {
            scope,
            format,
            expires_at,
            body,
            stack: Vec::new(),
            rule_stamps: HashMap::new(),
        }
    }

    pub fn body(&self) -> &str {
        &self.body
    }

    fn append(
        &mut self,
        request: Request<'_>,
        pin: CtOutput<Sha256>,
        limit: usize,
    ) -> Result<CtOutput<Sha256>, Denial> {
        let separator = match self.format {
            _ if self.body.is_empty() => "",
            BodyFormat::PlainText => "\r\n",
            BodyFormat::Html => "<br>",
        };
        let added = separator
            .len()
            .checked_add(request.disclaimer.len())
            .ok_or(Denial::BodyLimit)?;
        if self.body.len().checked_add(added).is_none_or(|n| n > limit) {
            return Err(Denial::BodyLimit);
        }

        let prior = match self.stack.last() {
            Some(stamp) => stamp.tail.clone().into_bytes(),
            None => {
                let original = CtOutput::new(Sha256::digest(self.body.as_bytes()));
                if original == digest([0; 32]) {
                    return Err(Denial::InvalidHistory);
                }
                original.into_bytes()
            }
        };
        let tail = CtOutput::new(
            Sha256::new()
                .chain_update(b"setjoin:disclaimer-stack:v1\0")
                .chain_update(self.scope.tenant_id.to_be_bytes())
                .chain_update(self.scope.message_id)
                .chain_update(self.expires_at.to_be_bytes())
                .chain_update(prior)
                .chain_update([u8::from(self.format == BodyFormat::Html)])
                .chain_update(request.binding.rule_id.to_be_bytes())
                .chain_update(request.binding.generation.0.to_be_bytes())
                .chain_update(pin.clone().into_bytes())
                .finalize(),
        );
        if tail == digest([0; 32]) {
            return Err(Denial::InvalidHistory);
        }
        self.stack.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.body
            .try_reserve_exact(added)
            .map_err(|_| Denial::Capacity)?;
        self.body.push_str(separator);
        self.body.push_str(request.disclaimer);
        self.stack.push(Stamp {
            pin,
            tail: tail.clone(),
        });
        Ok(tail)
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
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

// Parse a closed, attribute-free subset. The visible-text check below also
// sees tokens split across tags. No numeric escapes or arbitrary entities.
fn html_text(mut rest: &str, view: &mut String) -> Result<(), Denial> {
    use Denial::InvalidDisclaimer;
    const DEPTH: usize = 16;
    const TAGS: &[&str] = &["b", "i", "u", "strong", "em", "span", "p", "div"];
    let mut tags = Vec::new();
    tags.try_reserve_exact(DEPTH)
        .map_err(|_| Denial::Capacity)?;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('<') {
            let (tag, tail) = after.split_once('>').ok_or(InvalidDisclaimer)?;
            rest = tail;
            if let Some(name) = tag.strip_prefix('/') {
                if tags.pop() != Some(name) {
                    return Err(InvalidDisclaimer);
                }
            } else if !matches!(tag, "br" | "br/" | "br /") {
                if tags.len() >= DEPTH
                    || !TAGS.contains(&tag)
                    || (matches!(tag, "p" | "div")
                        && tags.last().is_some_and(|parent| *parent != "div"))
                {
                    return Err(InvalidDisclaimer);
                }
                tags.push(tag);
            }
        } else if let Some(after) = rest.strip_prefix('&') {
            let (name, tail) = after.split_once(';').ok_or(InvalidDisclaimer)?;
            rest = tail;
            view.push(match name {
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => return Err(InvalidDisclaimer),
            });
        } else {
            let end = rest.find(['<', '&']).unwrap_or(rest.len());
            let (chunk, tail) = rest.split_at_checked(end).ok_or(InvalidDisclaimer)?;
            view.push_str(chunk);
            rest = tail;
        }
    }
    if !tags.is_empty() {
        return Err(InvalidDisclaimer);
    }
    Ok(())
}

fn validate_disclaimer(
    text: &str,
    format: BodyFormat,
    policy: Policy,
) -> Result<CtOutput<Sha256>, Denial> {
    if text.len() > policy.max_disclaimer_bytes {
        return Err(Denial::DisclaimerLimit);
    }
    if text.chars().any(forbidden) {
        return Err(Denial::InvalidDisclaimer);
    }
    let mut view = String::new();
    view.try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    match format {
        BodyFormat::PlainText if text.contains('<') => return Err(Denial::InvalidDisclaimer),
        BodyFormat::PlainText => view.push_str(text),
        BodyFormat::Html => html_text(text, &mut view)?,
    }
    if event_assignment(&view) {
        return Err(Denial::InvalidDisclaimer);
    }
    view.make_ascii_lowercase();
    view.retain(|c| c != ' ');
    if view.is_empty()
        || ["javascript:", "vbscript:", "data:", "setjoin-disclaimer:"]
            .iter()
            .any(|scheme| view.contains(scheme))
    {
        return Err(Denial::InvalidDisclaimer);
    }
    let pin = CtOutput::new(Sha256::digest(text.as_bytes()));
    if pin == digest([0; 32]) || pin != digest(policy.disclaimer_sha256) {
        return Err(Denial::PinMismatch);
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use BodyFormat::*;
    use Denial::*;
    use Outcome::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(3),
    };
    const TEMPLATE: &str = "Legal";
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        scope: Scope {
            tenant_id: 7,
            message_id: [1; 16],
        },
        applications: Some(0),
        disclaimer: TEMPLATE,
    };
    const RETRY: Request<'static> = Request {
        applications: Some(1),
        ..REQUEST
    };

    fn policy(text: &str) -> Policy {
        Policy {
            disclaimer_sha256: Sha256::digest(text.as_bytes()).into(),
            max_disclaimer_bytes: MAX_DISCLAIMER_BYTES,
            max_body_bytes: MAX_BODY_BYTES,
            max_stack: MAX_STACK,
            allow_plain: true,
            allow_html: true,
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

    fn guard() -> Guard {
        Guard::new(BINDING, policy(TEMPLATE)).unwrap()
    }

    fn mail() -> Message {
        Message::fresh(REQUEST.scope, PlainText, 100, "body".into())
    }

    fn run(
        guard: &mut Guard,
        live: Snapshot,
        request: Request<'_>,
        message: &mut Message,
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
                Guard::new(binding, policy(TEMPLATE)),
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
        assert_eq!(
            guard().apply_with(&live(), REQUEST, &mut mail(), 0, |tenant| access
                .require_direct_user(tenant)),
            Ok(Inserted)
        );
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
    fn stale_looser_snapshots_cannot_restore_any_limit_or_format() {
        let mut g = guard();
        let limits = Policy {
            max_disclaimer_bytes: TEMPLATE.len(),
            max_body_bytes: "body\r\nLegal".len(),
            max_stack: 1,
            allow_html: false,
            ..policy(TEMPLATE)
        };
        let mut m = mail();
        let tight = Snapshot {
            policy: Some(limits),
            ..live()
        };
        let bad = Request {
            applications: None,
            ..REQUEST
        };
        assert_eq!(run(&mut g, tight, bad, &mut m, 1), Err(InvalidHistory));
        assert_eq!(run(&mut g, live(), REQUEST, &mut m, 2), Ok(Inserted));
        assert_eq!(m.body(), "body\r\nLegal");
        assert_eq!(run(&mut g, live(), RETRY, &mut m, 3), Ok(AlreadyPresent));
        assert_eq!(g.held_floor.max_stack, 1);
        let long = Request {
            disclaimer: "Legal!",
            ..REQUEST
        };
        assert_eq!(
            run(&mut g, live(), long, &mut mail(), 3),
            Err(DisclaimerLimit)
        );
        let mut html = Message::fresh(REQUEST.scope, Html, 100, String::new());
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut html, 3),
            Err(FormatDenied)
        );
        let mut large = mail();
        large.scope.message_id = [4; 16];
        large.body.push('!');
        let next = Request {
            scope: large.scope,
            ..REQUEST
        };
        assert_eq!(run(&mut g, live(), next, &mut large, 3), Err(BodyLimit));
        assert_eq!(large.body(), "body!");
        assert!(large.stack.is_empty());

        let tighter = Policy {
            max_disclaimer_bytes: 4,
            ..limits
        };
        let snapshot = Snapshot {
            policy: Some(tighter),
            ..live()
        };
        for state in [snapshot, live()] {
            assert_eq!(run(&mut g, state, RETRY, &mut m, 3), Err(DisclaimerLimit));
        }
    }

    #[test]
    fn disjoint_invalid_or_bad_time_never_poison_limits_clock_or_replay() {
        let mut g = guard();
        let base = policy(TEMPLATE);
        let html = Policy {
            allow_plain: false,
            ..base
        };
        let mut m = Message::fresh(REQUEST.scope, Html, 100, String::new());
        let first = Snapshot {
            policy: Some(html),
            ..live()
        };
        assert_eq!(run(&mut g, first, REQUEST, &mut m, 2), Ok(Inserted));
        let mut later = mail();
        later.expires_at = 300;
        for invalid in [
            Policy {
                allow_html: false,
                max_body_bytes: 1,
                ..base
            },
            Policy {
                max_stack: 0,
                ..base
            },
            Policy {
                max_disclaimer_bytes: usize::MAX,
                ..base
            },
            Policy {
                max_body_bytes: 0,
                ..base
            },
            Policy {
                disclaimer_sha256: [0; 32],
                ..base
            },
            policy("changed"),
        ] {
            let state = Snapshot {
                policy: Some(invalid),
                ..live()
            };
            assert_eq!(
                run(&mut g, state, REQUEST, &mut later, 200),
                Err(InvalidPolicy)
            );
        }
        let restrictive = Snapshot {
            policy: Some(Policy {
                max_stack: 1,
                ..base
            }),
            ..live()
        };
        for now in [-1, 1, 100, i64::MAX] {
            assert_eq!(
                run(&mut g, restrictive, RETRY, &mut m, now),
                Err(InvalidClock)
            );
        }
        later.expires_at = i64::MAX;
        assert_eq!(
            run(&mut g, restrictive, REQUEST, &mut later, 3),
            Err(InvalidClock)
        );
        assert_eq!(g.last_now, 2);
        assert_eq!(g.held_floor.max_stack, MAX_STACK);
        assert_eq!(g.held_floor.max_body_bytes, MAX_BODY_BYTES);
        assert_eq!(g.replay.len(), 1);
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut mail(), 2),
            Err(FormatDenied)
        );
        assert_eq!(run(&mut g, live(), RETRY, &mut m, 2), Ok(AlreadyPresent));
    }

    #[test]
    fn exact_pins_and_safe_fragments_obey_inclusive_utf8_limits() {
        let zero = Policy {
            disclaimer_sha256: [0; 32],
            ..policy(TEMPLATE)
        };
        assert!(matches!(Guard::new(BINDING, zero), Err(InvalidPolicy)));
        let mut g = guard();
        let wrong = Request {
            disclaimer: "legal",
            ..REQUEST
        };
        let mut m = mail();
        let result = run(&mut g, live(), wrong, &mut m, 1);
        assert_eq!(format!("{result:?}"), "Err(PinMismatch)");
        assert!(g.replay.is_empty());
        assert_eq!(m.body(), "body");

        let text = "<p>Legal &amp; <b>条款</b></p>";
        let exact = Policy {
            max_disclaimer_bytes: text.len(),
            ..policy(text)
        };
        let short = Policy {
            max_disclaimer_bytes: text.len() - 1,
            ..exact
        };
        assert!(matches!(
            validate_disclaimer(text, Html, short),
            Err(DisclaimerLimit)
        ));
        let mut html = Message::fresh(REQUEST.scope, Html, 100, "body".into());
        let state = Snapshot {
            policy: Some(exact),
            ..live()
        };
        let mut g = Guard::new(BINDING, exact).unwrap();
        let request = Request {
            disclaimer: text,
            ..REQUEST
        };
        assert_eq!(run(&mut g, state, request, &mut html, 0), Ok(Inserted));
        assert_eq!(html.body(), format!("body<br>{text}"));
        let max = "x".repeat(MAX_DISCLAIMER_BYTES);
        assert!(validate_disclaimer(&max, PlainText, policy(&max)).is_ok());
    }

    #[test]
    fn even_approved_bytes_cannot_carry_active_content_or_invisibles() {
        for text in [
            "",
            "   ",
            "<b> </b>",
            "<script>alert(1)</script>",
            "<ScRiPt/>",
            "<iframe src=x>",
            "<svg/onload=x>",
            "<img src=x onerror=bad>",
            "<p style=x>notice</p>",
            "<b ONCLICK = 'x'>text</b>",
            "onMouseOver=x",
            "jaVaScRipt:bad",
            "java script :bad",
            "java<b>script</b>:bad",
            "on<i>click</i> = bad",
            "<a href='javascript:x'>link</a>",
            "java&#x73;cript:x",
            "&#12;",
            "&nbsp;",
            "&lt;script&gt;",
            "<!--x-->",
            "<b>bad</i>",
            "<span>bad",
            "<div",
            "setjoin-disclaimer:v1:",
        ] {
            assert!(matches!(
                validate_disclaimer(text, Html, policy(text)),
                Err(InvalidDisclaimer)
            ));
        }
        let deep = format!("{}x{}", "<b>".repeat(17), "</b>".repeat(17));
        assert!(matches!(
            validate_disclaimer(&deep, Html, policy(&deep)),
            Err(InvalidDisclaimer)
        ));
        for format in [PlainText, Html] {
            for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
                '\u{a0}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{2003}',
                '\u{200b}',
                '\u{202e}',
                '\u{2066}',
                '\u{3164}',
                '\u{fe00}',
                '\u{fe0f}',
                '\u{ffa0}',
                '\u{e0100}',
                '\u{e01ef}',
            ]) {
                let text = format!("a{c}b");
                assert!(matches!(
                    validate_disclaimer(&text, format, policy(&text)),
                    Err(InvalidDisclaimer)
                ));
            }
            for text in ["<iframe>", "JAVASCRIPT:", "onload = bad", "<script>"] {
                assert!(matches!(
                    validate_disclaimer(text, format, policy(text)),
                    Err(InvalidDisclaimer)
                ));
            }
        }
    }

    #[test]
    fn shared_notice_deduplicates_across_rules_and_later_appends_preserve_retries() {
        let mut g = guard();
        let mut m = mail();
        assert_eq!(run(&mut g, live(), REQUEST, &mut m, 0), Ok(Inserted));
        let binding = Binding {
            rule_id: 32,
            ..BINDING
        };
        let same = Request { binding, ..RETRY };
        let one = Policy {
            max_stack: 1,
            ..policy(TEMPLATE)
        };
        let mut other = Guard::new(binding, one).unwrap();
        let state = Snapshot {
            binding,
            policy: Some(one),
            ..live()
        };
        assert_eq!(run(&mut other, state, same, &mut m, 0), Ok(AlreadyPresent));
        assert_eq!(m.body(), "body\r\nLegal");
        let next = Request {
            binding: Binding {
                rule_id: 33,
                ..BINDING
            },
            disclaimer: "Other",
            ..RETRY
        };
        let limits = policy(next.disclaimer);
        let mut third = Guard::new(next.binding, limits).unwrap();
        let state = Snapshot {
            binding: next.binding,
            policy: Some(limits),
            ..live()
        };
        assert_eq!(run(&mut third, state, next, &mut m, 1), Ok(Inserted));
        let two = Request {
            applications: Some(2),
            ..RETRY
        };
        assert_eq!(run(&mut g, live(), two, &mut m, 1), Ok(AlreadyPresent));
        assert_eq!(m.body(), "body\r\nLegal\r\nOther");
        assert_eq!(run(&mut g, live(), RETRY, &mut m, 1), Err(InvalidHistory));

        let mut stale = mail();
        assert_eq!(
            run(&mut guard(), live(), REQUEST, &mut stale, 0),
            Ok(Inserted)
        );
        assert_eq!(
            run(&mut g, live(), RETRY, &mut stale, 2),
            Err(ReplayConflict)
        );
        let tight = Snapshot {
            policy: Some(one),
            ..live()
        };
        assert_eq!(run(&mut g, tight, two, &mut m, 2), Err(StackLimit));
        assert_eq!(run(&mut g, live(), two, &mut m, 2), Err(StackLimit));
    }

    #[test]
    fn shared_notice_cannot_change_when_the_sharing_rule_is_revised() {
        let mut m = mail();
        assert_eq!(run(&mut guard(), live(), REQUEST, &mut m, 0), Ok(Inserted));
        let mut binding = Binding {
            rule_id: 32,
            ..BINDING
        };
        for (generation, disclaimer, expected) in [
            (3, TEMPLATE, Ok(AlreadyPresent)),
            (4, "Changed", Err(ReplayConflict)),
            (5, TEMPLATE, Ok(AlreadyPresent)),
        ] {
            binding.generation = Generation(generation);
            let limits = policy(disclaimer);
            let mut g = Guard::new(binding, limits).unwrap();
            let state = Snapshot {
                binding,
                policy: Some(limits),
                ..live()
            };
            let request = Request {
                binding,
                disclaimer,
                ..RETRY
            };
            assert_eq!(run(&mut g, state, request, &mut m, 1), expected);
            assert_eq!(g.replay.is_empty(), expected.is_err());
            assert_eq!(m.stack.len(), 1);
            assert_eq!(m.body(), "body\r\nLegal");
        }
    }

    #[test]
    fn conflicting_rule_or_overfull_stack_cannot_partially_edit() {
        let mut m = mail();
        assert_eq!(run(&mut guard(), live(), REQUEST, &mut m, 0), Ok(Inserted));
        for (rule_id, reason) in [(31, ReplayConflict), (32, StackLimit)] {
            let binding = Binding {
                rule_id,
                generation: Generation(4),
                ..BINDING
            };
            let next = Request {
                binding,
                disclaimer: "Changed",
                ..RETRY
            };
            let one = Policy {
                max_stack: 1,
                ..policy(next.disclaimer)
            };
            let mut g = Guard::new(binding, one).unwrap();
            let state = Snapshot {
                binding,
                policy: Some(one),
                ..live()
            };
            assert_eq!(run(&mut g, state, next, &mut m, 0), Err(reason));
            assert!(g.replay.is_empty());
            assert_eq!(m.stack.len(), 1);
            assert_eq!(m.body(), "body\r\nLegal");
        }
    }

    #[test]
    fn replay_rejects_forks_and_reclaims_only_expired_keys() {
        let mut g = guard();
        let mut first = mail();
        assert_eq!(run(&mut g, live(), REQUEST, &mut first, 1), Ok(Inserted));
        assert_eq!(
            run(&mut g, live(), REQUEST, &mut mail(), 1),
            Err(ReplayConflict)
        );
        for mut fork in [
            Message::fresh(REQUEST.scope, PlainText, 100, "other".into()),
            Message::fresh(REQUEST.scope, Html, 100, "body".into()),
            Message::fresh(REQUEST.scope, PlainText, 101, "body".into()),
        ] {
            assert_eq!(
                run(&mut guard(), live(), REQUEST, &mut fork, 1),
                Ok(Inserted)
            );
            assert_eq!(
                run(&mut g, live(), RETRY, &mut fork, 1),
                Err(ReplayConflict)
            );
        }
        for n in 1..MAX_REPLAYS {
            g.replay.insert(
                (n as u128).to_be_bytes(),
                Replay {
                    expires_at: 50,
                    depth: 1,
                    tail: digest([2; 32]),
                },
            );
        }
        let mut other = mail();
        other.scope.message_id = [2; 16];
        let second = Request {
            scope: other.scope,
            ..REQUEST
        };
        assert_eq!(run(&mut g, live(), second, &mut other, 49), Err(Capacity));
        assert_eq!(other.body(), "body");
        assert_eq!(
            run(&mut g, live(), RETRY, &mut first, 49),
            Ok(AlreadyPresent)
        );
        assert_eq!(run(&mut g, live(), second, &mut other, 50), Ok(Inserted));
        assert_eq!(g.replay.len(), 2);
        assert_eq!(
            run(&mut g, live(), RETRY, &mut first, 50),
            Ok(AlreadyPresent)
        );
    }
}
