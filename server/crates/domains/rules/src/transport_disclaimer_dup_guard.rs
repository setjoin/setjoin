//! Offline append to one verified editable UTF-8 text/plain body. Markers are
//! detached server metadata. Never serialize them into mail or derive delivery
//! identity, deadline, application count or key from sender-controlled data.
//! Serialize all rules for a delivery, committing the body, complete inventory
//! and count together. Restore the guard's fences before reuse across workers.
//! The MIME owner checks protection and wire size and signs after all edits.
//! Any denial stops delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{
    MAX_ACTIONS as MAX_APPLICATIONS, MAX_DELIVERIES_PER_HOUR as MAX_TRACKED_MESSAGES,
};
pub use crate::transport_disclaimer_cap_guard::{
    Binding, Scope, Tenant, MAX_BODY_BYTES, MAX_DISCLAIMER_BYTES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SEPARATOR: &str = "\r\n";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive UTF-8 bytes for this rule's expanded notice.
    pub max_disclaimer_bytes: usize,
    /// Total across rules. An authenticated retry consumes no further slots.
    pub max_applications_per_message: usize,
    /// Inclusive decoded body bytes, including CRLF separators.
    pub max_body_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_disclaimer_bytes: MAX_DISCLAIMER_BYTES,
        max_applications_per_message: MAX_APPLICATIONS,
        max_body_bytes: MAX_BODY_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_disclaimer_bytes).contains(&self.max_disclaimer_bytes)
            || !(1..=ceiling.max_applications_per_message)
                .contains(&self.max_applications_per_message)
            || !(1..=ceiling.max_body_bytes).contains(&self.max_body_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.max_disclaimer_bytes = self.max_disclaimer_bytes.min(live.max_disclaimer_bytes);
        self.max_applications_per_message = self
            .max_applications_per_message
            .min(live.max_applications_per_message);
        self.max_body_bytes = self.max_body_bytes.min(live.max_body_bytes);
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
    pub tenant: &'a Tenant<'a>,
    pub scope: Scope,
    /// Stable, exclusive delivery deadline in UTC Unix seconds.
    pub expires_at: i64,
    /// Independent committed count across all rules. None for unknown history.
    pub applications: Option<usize>,
    /// Fully expanded, single-line plain text.
    pub disclaimer: &'a str,
}

/// One detached record per append in delivery order. Treat restored records
/// as untrusted until the complete chain has been authenticated.
#[derive(Clone, Copy)]
pub struct Marker {
    pub binding: Binding,
    /// Byte length of the preceding body, excluding this append's separator.
    pub start: usize,
    pub pin: [u8; 32],
}

pub struct Message {
    pub scope: Scope,
    pub body: String,
    pub markers: Vec<Marker>,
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
    InvalidHistory,
    InvalidDisclaimer,
    InvalidBody,
    DisclaimerLimit,
    ApplicationLimit,
    BodyLimit,
    MarkerTamper,
    Capacity,
}

// Exact system column of the private admin-identity PERM_CLASSES, checked below.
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
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // Another unconfined role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Replay {
    expires_at: i64,
    /// Pin at the highest authenticated count. A stripped suffix cannot
    /// authorize another application, even with a stale matching count.
    count: usize,
    pin: CtOutput<Sha256>,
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
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            replay: HashMap::new(),
        })
    }

    /// Clockless lifecycle feed. Only stronger matching evidence can replace
    /// a terminal stop. Quarantine is reversible and checked after admission.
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

    /// Reauthorize even an exact retry. Use fresh principals from one sealed
    /// admission, a dedicated tenant key and trusted UTC Unix seconds.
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
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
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
        let tenant = self.binding.tenant_id;
        if request.binding != self.binding
            || live.binding != self.binding
            || request.tenant.tenant_id != tenant
            || request.scope.tenant_id != tenant
            || request.scope != message.scope
            || request.scope.message_id == [0; 16]
        {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(tenant)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || now < self.last_now
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidClock);
        }
        if digest(*request.tenant.marker_key) == digest([0; 32]) {
            return Err(Denial::InvalidBinding);
        }
        self.held_floor.tighten(policy);
        self.last_now = now;
        let limits = self.held_floor;
        validate_disclaimer(request.disclaimer, limits.max_disclaimer_bytes)?;
        if message.body.len() > limits.max_body_bytes {
            return Err(Denial::BodyLimit);
        }
        let count = message.markers.len();
        if count > limits.max_applications_per_message {
            return Err(Denial::ApplicationLimit);
        }
        if request.applications != Some(count) {
            return Err(Denial::InvalidHistory);
        }

        let id = request.scope.message_id;
        let previous = self.replay.get(&id).filter(|r| r.expires_at > now);
        let (tail, present) = message.authenticate(request, previous)?;
        if !present && count >= limits.max_applications_per_message {
            return Err(Denial::ApplicationLimit);
        }
        // Exact retries need no replay slot, even at capacity.
        if previous.is_some_and(|record| record.count == count) {
            return Ok(Outcome::AlreadyPresent);
        }
        if previous.is_none() && self.replay.len() >= MAX_TRACKED_MESSAGES {
            self.replay.retain(|_, record| record.expires_at > now);
            if self.replay.len() >= MAX_TRACKED_MESSAGES {
                return Err(Denial::Capacity);
            }
        }
        self.replay.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let (outcome, pin) = if present {
            (Outcome::AlreadyPresent, tail)
        } else {
            let pin = message.append(request, tail, limits.max_body_bytes)?;
            (Outcome::Inserted, pin)
        };
        self.replay.insert(
            id,
            Replay {
                expires_at: request.expires_at,
                count: message.markers.len(),
                pin: digest(pin),
            },
        );
        Ok(outcome)
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

// RFC 2104 with a fixed 32-byte key. The rules crate has sha2 but no direct
// hmac dependency. All fields except the final notice are fixed width. The
// first link covers SHA-256(original body), later links cover the prior MAC.
fn marker_pin(
    request: Request<'_>,
    binding: Binding,
    previous: [u8; 32],
    notice: &str,
) -> Result<[u8; 32], Denial> {
    let pad = |byte| {
        let mut block = [byte; 64];
        for (slot, k) in block.iter_mut().zip(request.tenant.marker_key) {
            *slot ^= k;
        }
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(b"setjoin-disclaimer:detached:v1\0")
        .chain_update(binding.tenant_id.to_be_bytes())
        .chain_update(binding.rule_id.to_be_bytes())
        .chain_update(binding.generation.0.to_be_bytes())
        .chain_update(request.scope.message_id)
        .chain_update(request.expires_at.to_be_bytes())
        .chain_update(previous)
        .chain_update(notice.as_bytes())
        .finalize();
    let pin = Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into();
    if digest(pin) == digest([0; 32]) {
        return Err(Denial::MarkerTamper);
    }
    Ok(pin)
}

impl Message {
    fn authenticate(
        &self,
        request: Request<'_>,
        previous: Option<&Replay>,
    ) -> Result<([u8; 32], bool), Denial> {
        use Denial::MarkerTamper;
        if let Some(record) = previous {
            if record.expires_at != request.expires_at
                || self
                    .markers
                    .get(record.count.checked_sub(1).ok_or(MarkerTamper)?)
                    .is_none_or(|m| digest(m.pin) != record.pin)
            {
                return Err(MarkerTamper);
            }
        }
        let original_len = self.markers.first().map_or(self.body.len(), |m| m.start);
        let original = self.body.get(..original_len).ok_or(MarkerTamper)?;
        if original
            .chars()
            .any(|c| !matches!(c, '\r' | '\n') && forbidden(c))
            || original.split('\r').skip(1).any(|s| !s.starts_with('\n'))
        {
            return Err(Denial::InvalidBody);
        }
        let mut tail = Sha256::digest(original.as_bytes()).into();
        if digest(tail) == digest([0; 32]) {
            return Err(MarkerTamper);
        }
        let mut present = false;
        let mut records = self.markers.iter().enumerate().peekable();
        while let Some((index, marker)) = records.next() {
            let binding = marker.binding;
            if binding.tenant_id != request.binding.tenant_id
                || binding.rule_id <= 0
                || binding.generation == Generation(0)
                || digest(marker.pin) == digest([0; 32])
                || self
                    .markers
                    .iter()
                    .take(index)
                    .any(|m| m.binding.rule_id == binding.rule_id)
            {
                return Err(MarkerTamper);
            }
            let end = records
                .peek()
                .map_or(self.body.len(), |(_, next)| next.start);
            let block = self.body.get(marker.start..end).ok_or(MarkerTamper)?;
            let notice = if marker.start == 0 {
                block
            } else {
                block.strip_prefix(SEPARATOR).ok_or(MarkerTamper)?
            };
            if !(1..=MAX_DISCLAIMER_BYTES).contains(&notice.len()) {
                return Err(MarkerTamper);
            }
            tail = marker_pin(request, binding, tail, notice)?;
            if digest(tail) != digest(marker.pin) {
                return Err(MarkerTamper);
            }
            if binding.rule_id == request.binding.rule_id {
                if binding != request.binding || notice != request.disclaimer {
                    return Err(MarkerTamper);
                }
                present = true;
            } else {
                // Earlier rules may have different live ceilings, but every
                // restored notice must still satisfy the plain text grammar.
                validate_disclaimer(notice, MAX_DISCLAIMER_BYTES)?;
            }
        }
        if previous.is_some() && !present {
            return Err(MarkerTamper);
        }
        Ok((tail, present))
    }

    fn append(
        &mut self,
        request: Request<'_>,
        tail: [u8; 32],
        limit: usize,
    ) -> Result<[u8; 32], Denial> {
        let start = self.body.len();
        let separator = if start == 0 { "" } else { SEPARATOR };
        let added = separator
            .len()
            .checked_add(request.disclaimer.len())
            .ok_or(Denial::BodyLimit)?;
        if start.checked_add(added).is_none_or(|size| size > limit) {
            return Err(Denial::BodyLimit);
        }
        let pin = marker_pin(request, request.binding, tail, request.disclaimer)?;
        self.markers.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.body
            .try_reserve_exact(added)
            .map_err(|_| Denial::Capacity)?;
        self.body.push_str(separator);
        self.body.push_str(request.disclaimer);
        self.markers.push(Marker {
            binding: request.binding,
            start,
            pin,
        });
        Ok(pin)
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

fn validate_disclaimer(text: &str, limit: usize) -> Result<(), Denial> {
    if text.len() > limit {
        return Err(Denial::DisclaimerLimit);
    }
    // A single plain line. Reject all tag openers and script schemes,
    // including mixed case and whitespace-split spellings.
    if text.trim().is_empty()
        || text.contains('<')
        || text.chars().any(forbidden)
        || event_assignment(text)
    {
        return Err(Denial::InvalidDisclaimer);
    }
    let mut folded = String::new();
    folded
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    for c in text.chars().filter(|c| *c != ' ') {
        folded.push(c.to_ascii_lowercase());
    }
    if ["javascript:", "vbscript:", "data:", "setjoin-disclaimer:"]
        .iter()
        .any(|s| folded.contains(s))
    {
        return Err(Denial::InvalidDisclaimer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Outcome::*;

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 12,
        generation: Generation(3),
    };
    const OTHER: Binding = Binding {
        rule_id: 13,
        ..RULE
    };
    const LIVE: Snapshot = Snapshot {
        binding: RULE,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(Policy::MAX),
    };
    const REQUEST: Request<'static> = Request {
        binding: RULE,
        tenant: &Tenant {
            tenant_id: 7,
            marker_key: &[8; 32],
        },
        scope: Scope {
            tenant_id: 7,
            message_id: [9; 16],
        },
        expires_at: 100,
        applications: Some(0),
        disclaimer: "Notice",
    };
    const RETRY: Request<'static> = Request {
        applications: Some(1),
        ..REQUEST
    };

    fn message(body: &str) -> Message {
        Message {
            scope: REQUEST.scope,
            body: body.into(),
            markers: Vec::new(),
        }
    }

    fn run(
        guard: &mut Guard,
        request: Request<'_>,
        msg: &mut Message,
        now: i64,
    ) -> Result<Outcome, Denial> {
        let live = Snapshot {
            binding: request.binding,
            policy: Some(guard.ceiling),
            ..LIVE
        };
        guard.apply_with(&live, request, msg, now, |tenant| {
            assert_eq!(tenant, RULE.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn foreign_requests_neither_discover_nor_install_a_stop() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..RULE
            },
            Binding {
                rule_id: -1,
                ..RULE
            },
            Binding {
                generation: Generation(0),
                ..RULE
            },
        ] {
            assert!(matches!(
                Guard::new(binding, Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut msg = message("");
        let stop = Snapshot {
            legal_hold: true,
            quarantined: true,
            ..LIVE
        };
        for binding in [
            OTHER,
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding {
                generation: Generation(4),
                ..RULE
            },
        ] {
            assert_eq!(
                guard.observe(&Snapshot { binding, ..stop }),
                Err(InvalidBinding)
            );
            let request = Request { binding, ..REQUEST };
            for live in [
                stop,
                Snapshot {
                    quarantined: true,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    guard.apply_with(&live, request, &mut msg, -1, |_| unreachable!()),
                    Err(InvalidBinding)
                );
            }
            guard.observe(&LIVE)?;
        }
        assert_eq!(guard.observe(&stop), Err(LegalHold));
        for request in [
            Request {
                binding: OTHER,
                ..REQUEST
            },
            Request {
                scope: Scope {
                    message_id: [0; 16],
                    ..REQUEST.scope
                },
                ..REQUEST
            },
            Request {
                tenant: &Tenant {
                    tenant_id: 8,
                    ..*REQUEST.tenant
                },
                ..REQUEST
            },
        ] {
            assert_eq!(
                guard.apply_with(&LIVE, request, &mut msg, 0, |_| unreachable!()),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_terminal_evidence_only_strengthens() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        for (live, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    revoked: true,
                    disabled: true,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..LIVE
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..LIVE
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..LIVE
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..LIVE
                },
                LegalHold,
            ),
        ] {
            let partial = Snapshot {
                policy: None,
                quarantined: true,
                ..live
            };
            assert_eq!(
                guard.apply_with(
                    &partial,
                    REQUEST,
                    &mut message(""),
                    i64::MAX,
                    |_| unreachable!()
                ),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_dynamic_checks() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut msg = message("\0");
        let quarantined = Snapshot {
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for live in [
            quarantined,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [-1, 0, i64::MAX] {
                let bad = Request {
                    applications: None,
                    disclaimer: "<script>",
                    ..REQUEST
                };
                assert_eq!(
                    guard.apply_with(&live, bad, &mut msg, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            guard.apply_with(&quarantined, REQUEST, &mut msg, 0, |_| Ok(())),
            Err(Quarantined)
        );
        assert_eq!(run(&mut guard, REQUEST, &mut message(""), 0), Ok(Inserted));
        Ok(())
    }

    #[test]
    fn only_valid_policy_and_clock_tighten_the_floor() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut msg = message("Body");
        let tight = Policy {
            max_disclaimer_bytes: 1,
            ..Policy::MAX
        };
        for n in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_disclaimer_bytes: n,
                    ..Policy::MAX
                },
                Policy {
                    max_applications_per_message: n,
                    ..tight
                },
                Policy {
                    max_body_bytes: n,
                    ..tight
                },
            ] {
                assert!(matches!(Guard::new(RULE, policy), Err(InvalidPolicy)));
                let bad = Snapshot {
                    policy: Some(policy),
                    ..LIVE
                };
                assert_eq!(
                    guard.apply_with(&bad, REQUEST, &mut msg, 90, |_| Ok(())),
                    Err(InvalidPolicy)
                );
            }
        }
        let limited = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        for now in [i64::MIN, -1, REQUEST.expires_at, i64::MAX] {
            assert_eq!(
                guard.apply_with(&limited, REQUEST, &mut msg, now, |_| Ok(())),
                Err(InvalidClock)
            );
        }
        assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Ok(Inserted));
        assert_eq!(
            guard.apply_with(&limited, RETRY, &mut msg, 2, |_| Ok(())),
            Err(DisclaimerLimit)
        );
        assert_eq!(run(&mut guard, RETRY, &mut msg, 1), Err(InvalidClock));
        assert_eq!(run(&mut guard, RETRY, &mut msg, 2), Err(DisclaimerLimit));
        assert_eq!(msg.body, "Body\r\nNotice");
        Ok(())
    }

    #[test]
    fn independent_hmac_fixture_and_plain_text_cannot_authorize_a_skip() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut msg = message("Body");
        assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Ok(Inserted));
        // Independent HMAC-SHA256 over the fixed metadata, SHA-256("Body") and "Notice".
        let expected = setjoin_contracts::ids::Digest::from_hex(
            "dcf0a54ac2b54402c5d2891978a0dbb3617181637099434d3444f25ee802ac38",
        )
        .unwrap();
        assert!(msg.markers[0].pin == expected.0);
        let mut fresh = Guard::new(RULE, Policy::MAX)?;
        assert_eq!(run(&mut fresh, RETRY, &mut msg, 1), Ok(AlreadyPresent));
        assert_eq!(msg.body, "Body\r\nNotice");
        assert_eq!(msg.markers.len(), 1);
        let mut forged = message("[setjoin-disclaimer:12]\r\nNotice");
        let mut other = Guard::new(RULE, Policy::MAX)?;
        assert_eq!(run(&mut other, REQUEST, &mut forged, 0), Ok(Inserted));
        assert_eq!(forged.body, "[setjoin-disclaimer:12]\r\nNotice\r\nNotice");
        Ok(())
    }

    #[test]
    fn verifies_every_link_even_after_a_matching_marker() -> Result<(), Denial> {
        let mut msg = message("Body");
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut other = Guard::new(OTHER, Policy::MAX)?;
        assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Ok(Inserted));
        let second = Request {
            binding: OTHER,
            disclaimer: "Other",
            ..RETRY
        };
        assert_eq!(run(&mut other, second, &mut msg, 0), Ok(Inserted));
        let retry = Request {
            applications: Some(2),
            ..RETRY
        };
        assert_eq!(run(&mut guard, retry, &mut msg, 0), Ok(AlreadyPresent));
        let check = |bad: &mut Message| -> Result<(), Denial> {
            let mut fresh = Guard::new(RULE, Policy::MAX)?;
            let before = bad.body.clone();
            assert_eq!(run(&mut fresh, retry, bad, 0), Err(MarkerTamper));
            assert!(bad.body == before && bad.markers.len() == 2);
            Ok(())
        };
        for index in 0..2 {
            let original = msg.markers[index];
            for byte in 0..32 {
                msg.markers[index].pin[byte] ^= 1;
                check(&mut msg)?;
                msg.markers[index] = original;
            }
            for changed in [
                Marker {
                    pin: [0; 32],
                    ..original
                },
                Marker {
                    start: usize::MAX,
                    ..original
                },
                Marker {
                    binding: Binding {
                        generation: Generation(4),
                        ..original.binding
                    },
                    ..original
                },
            ] {
                msg.markers[index] = changed;
                check(&mut msg)?;
            }
            msg.markers[index] = original;
        }
        for body in [
            "body\r\nNotice\r\nOther",
            "Body\r\nEdited\r\nOther",
            "Body\r\nNotice\r\nother",
            "Body\r\nNotice\nOther",
        ] {
            msg.body = body.into();
            check(&mut msg)?;
        }
        Ok(())
    }

    #[test]
    fn rejects_changed_scope_key_generation_and_notice() -> Result<(), Denial> {
        let mut msg = message("Body");
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let zero = Tenant {
            marker_key: &[0; 32],
            ..*REQUEST.tenant
        };
        assert_eq!(
            run(
                &mut guard,
                Request {
                    tenant: &zero,
                    ..REQUEST
                },
                &mut msg,
                0
            ),
            Err(InvalidBinding)
        );
        assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Ok(Inserted));
        let changed_key = Tenant {
            marker_key: &[1; 32],
            ..*REQUEST.tenant
        };
        for retry in [
            Request {
                tenant: &changed_key,
                ..RETRY
            },
            Request {
                expires_at: 99,
                ..RETRY
            },
            Request {
                scope: Scope {
                    message_id: [7; 16],
                    ..REQUEST.scope
                },
                ..RETRY
            },
            Request {
                binding: Binding {
                    generation: Generation(4),
                    ..RULE
                },
                ..RETRY
            },
            Request {
                disclaimer: "Changed",
                ..RETRY
            },
        ] {
            let mut fresh = Guard::new(retry.binding, Policy::MAX)?;
            msg.scope = retry.scope;
            assert_eq!(run(&mut fresh, retry, &mut msg, 0), Err(MarkerTamper));
        }
        Ok(())
    }

    #[test]
    fn count_and_utf8_limits_are_inclusive_and_fail_atomically() -> Result<(), Denial> {
        let text = "条款";
        let req = Request {
            disclaimer: text,
            ..REQUEST
        };
        let exact = Policy {
            max_applications_per_message: 1,
            max_disclaimer_bytes: text.len(),
            max_body_bytes: "a\r\n条款".len(),
        };
        for (policy, reason) in [
            (
                Policy {
                    max_body_bytes: exact.max_body_bytes - 1,
                    ..exact
                },
                BodyLimit,
            ),
            (
                Policy {
                    max_disclaimer_bytes: text.len() - 1,
                    ..exact
                },
                DisclaimerLimit,
            ),
        ] {
            let mut guard = Guard::new(RULE, policy)?;
            let mut msg = message("a");
            assert_eq!(run(&mut guard, req, &mut msg, 0), Err(reason));
            assert!(msg.markers.is_empty() && msg.body == "a" && guard.replay.is_empty());
        }
        let mut guard = Guard::new(RULE, exact)?;
        let mut msg = message("a");
        for applications in [None, Some(1), Some(usize::MAX)] {
            assert_eq!(
                run(
                    &mut guard,
                    Request {
                        applications,
                        ..req
                    },
                    &mut msg,
                    0
                ),
                Err(InvalidHistory)
            );
        }
        assert_eq!(run(&mut guard, req, &mut msg, 0), Ok(Inserted));
        let retry = Request {
            applications: Some(1),
            ..req
        };
        assert_eq!(run(&mut guard, retry, &mut msg, 0), Ok(AlreadyPresent));
        let mut other = Guard::new(OTHER, exact)?;
        assert_eq!(
            run(
                &mut other,
                Request {
                    binding: OTHER,
                    ..retry
                },
                &mut msg,
                0
            ),
            Err(ApplicationLimit)
        );
        assert!(msg.body == "a\r\n条款" && msg.markers.len() == 1);
        Ok(())
    }

    #[test]
    fn replay_history_is_per_delivery_and_reclaims_only_expired_entries() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        let mut msg = message("a");
        assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Ok(Inserted));
        assert_eq!(
            run(&mut guard, REQUEST, &mut message("a"), 0),
            Err(MarkerTamper)
        );
        let scope = Scope {
            message_id: [1; 16],
            ..REQUEST.scope
        };
        let later = Request {
            scope,
            expires_at: 200,
            ..REQUEST
        };
        let mut other = message("a");
        other.scope = scope;
        assert_eq!(run(&mut guard, later, &mut other, 0), Ok(Inserted));
        assert_eq!(run(&mut guard, RETRY, &mut msg, 0), Ok(AlreadyPresent));
        for n in 1..=MAX_TRACKED_MESSAGES - 2 {
            guard.replay.insert(
                (n as u128).to_be_bytes(),
                Replay {
                    expires_at: 200,
                    count: 1,
                    pin: digest([1; 32]),
                },
            );
        }
        let mut third = message("");
        third.scope.message_id = [2; 16];
        let req = Request {
            scope: third.scope,
            ..later
        };
        assert_eq!(run(&mut guard, req, &mut third, 99), Err(Capacity));
        assert!(third.body.is_empty() && third.markers.is_empty());
        assert_eq!(run(&mut guard, RETRY, &mut msg, 99), Ok(AlreadyPresent));
        assert_eq!(run(&mut guard, req, &mut third, 100), Ok(Inserted));
        assert!(!guard.replay.contains_key(&REQUEST.scope.message_id));
        assert!(guard.replay.contains_key(&scope.message_id));
        Ok(())
    }

    #[test]
    fn restored_inventory_and_body_must_be_safe_and_complete() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, Policy::MAX)?;
        for body in [
            "bad\rbreak",
            "bad\u{c}break",
            "bad\u{115f}break",
            "bad\u{e0100}break",
        ] {
            let mut msg = message(body);
            assert_eq!(run(&mut guard, REQUEST, &mut msg, 0), Err(InvalidBody));
            assert!(msg.body == body && msg.markers.is_empty());
        }
        let mut msg = message("é");
        let notice = "<script>";
        let pin = marker_pin(
            REQUEST,
            OTHER,
            Sha256::digest(msg.body.as_bytes()).into(),
            notice,
        )?;
        msg.markers.push(Marker {
            binding: OTHER,
            start: msg.body.len(),
            pin,
        });
        msg.body.push_str(SEPARATOR);
        msg.body.push_str(notice);
        assert_eq!(run(&mut guard, RETRY, &mut msg, 0), Err(InvalidDisclaimer));
        msg.markers[0].start = 1;
        assert_eq!(run(&mut guard, RETRY, &mut msg, 0), Err(MarkerTamper));
        assert!(guard.replay.is_empty());
        Ok(())
    }

    #[test]
    fn configured_ceiling_cannot_be_exceeded_or_silently_clamped() -> Result<(), Denial> {
        let ceiling = Policy {
            max_applications_per_message: 1,
            ..Policy::MAX
        };
        let mut guard = Guard::new(RULE, ceiling)?;
        let mut msg = message("");
        assert_eq!(
            guard.apply_with(&LIVE, REQUEST, &mut msg, 90, |_| Ok(())),
            Err(InvalidPolicy)
        );
        let text = "é".repeat(MAX_DISCLAIMER_BYTES / 2);
        let request = Request {
            disclaimer: &text,
            ..REQUEST
        };
        assert_eq!(run(&mut guard, request, &mut msg, 0), Ok(Inserted));
        assert!(msg.body == text);
        let oversized = text + "!";
        let retry = Request {
            disclaimer: &oversized,
            ..RETRY
        };
        assert_eq!(run(&mut guard, retry, &mut msg, 1), Err(DisclaimerLimit));
        assert_eq!(msg.body.len(), MAX_DISCLAIMER_BYTES);
        Ok(())
    }

    #[test]
    fn invalid_text_and_diagnostics() {
        for value in [
            "",
            "   ",
            "<sCrIpT>alert(1)",
            "<img src=x>",
            "onLoad = x",
            "java script :x",
            "DATA:text/html",
            "SETJOIN-DISCLAIMER:v1",
        ] {
            assert_eq!(
                validate_disclaimer(value, MAX_DISCLAIMER_BYTES),
                Err(InvalidDisclaimer)
            );
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\x0c',
            '\x7f',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{200b}',
            '\u{202e}',
            '\u{2069}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let result = validate_disclaimer(&format!("private{c}notice"), MAX_DISCLAIMER_BYTES);
            assert_eq!(format!("{result:?}"), "Err(InvalidDisclaimer)");
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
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
    fn only_direct_same_tenant_pipeline_with_exact_system_sod() {
        let actor = (ActorId::new(1).unwrap(), Generation(1));
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&set(&["system"])),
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
                admin: (ActorId::new(2).unwrap(), actor.1),
                ..a
            },
            Access { direct: false, ..a },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { classes: None, ..a },
            Access {
                classes: Some(&set(&[])),
                ..a
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..a
            },
            Access {
                classes: Some(&set(&["security"])),
                ..a
            },
            Access {
                permissions: &set(&["users.read"]),
                ..a
            },
        ] {
            assert_eq!(check(bad), Err(Forbidden));
        }
        for bad in [
            "users.impersonate",
            "mail.security",
            "mail.pipeline.extra",
            "*",
            "audit.read",
        ] {
            assert_eq!(
                check(Access {
                    permissions: &set(&["mail.pipeline", bad]),
                    ..a
                }),
                Err(Forbidden)
            );
        }
        for access in [
            Access { roles: 2, ..a },
            Access {
                admin_scope: None,
                ..a
            },
        ] {
            assert_eq!(check(access), Err(Forbidden));
            assert_eq!(
                access.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(())
            );
        }
    }
}
