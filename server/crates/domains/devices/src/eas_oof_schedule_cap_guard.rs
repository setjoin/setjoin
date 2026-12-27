//! Final Settings/Oof Set admission for one provisioned owner mailbox.
//! Serialize with enrollment events, policy refresh and replacement. Restore
//! terminal evidence, the held policy, clock and unexpired operations before
//! reuse. Persist only the returned plain replacement. Delivery still needs
//! fresh suppression, audience and sender-history checks.
#![forbid(unsafe_code)]

pub use crate::eas_fetch_item_body_cap_guard::{Binding, Device, Evidence};
use crate::eas_oof_schedule_guard as schedule;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger;
use schedule::{Replacement, MAX_HORIZON_SECONDS};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_oof_and_settings::{
    ExternalAudience, Message, OofState, Reply, Set, MAX_REPLY_BYTES,
};
use setjoin_http_wire::eas_sync::RemoteWipe;
use setjoin_http_wire::input::time::rfc3339;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
/// A successful operation stays reserved for this many server seconds.
pub const REPLAY_SECONDS: i64 = 60;
/// Per binding. Refuse writes at capacity until a reservation expires.
pub const MAX_OPERATIONS: usize = 256;

/// Only these fixed codes are suitable for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidClock,
    InvalidWindow,
    InvalidReply,
    ExternalDenied,
    InvalidOperation,
    Replay,
    Capacity,
}

/// Exact permitted external audience modes. Internal-only suppresses both
/// external slots when it is the sole permitted mode.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Audiences {
    pub internal_only: bool,
    pub known: bool,
    pub all: bool,
}

impl Audiences {
    fn allows(self, audience: ExternalAudience) -> bool {
        match audience {
            ExternalAudience::None => self.internal_only,
            ExternalAudience::Known => self.known,
            ExternalAudience::All => self.all,
        }
    }

    fn intersect(self, other: Self) -> Result<Self, Denial> {
        let common = Self {
            internal_only: self.internal_only && other.internal_only,
            known: self.known && other.known,
            all: self.all && other.all,
        };
        if !common.internal_only && !common.known && !common.all {
            return Err(Denial::InvalidPolicy);
        }
        Ok(common)
    }
}

/// Inclusive UTF-8 limits per wire reply, before converting HTML to text.
/// A valid policy can only narrow the held limits and audience modes.
/// The duration cap is separate from the Settings guard's forward horizon.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_text_bytes: usize,
    pub max_html_bytes: usize,
    pub max_schedule_seconds: i64,
    pub audiences: Audiences,
}

impl Policy {
    fn tighten(self, tenant: i64, held: Option<Self>) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_REPLY_BYTES).contains(&self.max_text_bytes)
            || !(1..=MAX_REPLY_BYTES).contains(&self.max_html_bytes)
            || !(1..=MAX_HORIZON_SECONDS).contains(&self.max_schedule_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        let prior = held.unwrap_or(self);
        Ok(Self {
            tenant_id: tenant,
            max_text_bytes: self.max_text_bytes.min(prior.max_text_bytes),
            max_html_bytes: self.max_html_bytes.min(prior.max_html_bytes),
            max_schedule_seconds: self.max_schedule_seconds.min(prior.max_schedule_seconds),
            audiences: self.audiences.intersect(prior.audiences)?,
        })
    }

    fn check_message(self, message: Option<Message<'_>>) -> Result<(), Denial> {
        let Some(message) = message else {
            return Ok(());
        };
        let (raw, limit) = match message.reply {
            Some(Reply::Text(text)) => (text, self.max_text_bytes),
            Some(Reply::HtmlNeedsSanitization(html)) => (html, self.max_html_bytes),
            None if !message.enabled => return Ok(()),
            None => return Err(Denial::InvalidReply),
        };
        if raw.len() > limit
            || (message.enabled && raw.trim().is_empty())
            || raw.chars().any(forbidden)
        {
            return Err(Denial::InvalidReply);
        }
        Ok(())
    }

    fn check_set(self, set: Set<'_>, now: i64) -> Result<ExternalAudience, Denial> {
        if let Some(duration) = set.duration {
            // Keep fractions for both the exact TTL and half-open expiry.
            let start_time = utc_nanos(duration.start)?;
            let end_time = utc_nanos(duration.end)?;
            let span = end_time
                .checked_sub(start_time)
                .ok_or(Denial::InvalidWindow)?;
            let ttl = nanos(self.max_schedule_seconds)?;
            if !(1..=ttl).contains(&span)
                || (set.state == OofState::Scheduled && end_time <= nanos(now)?)
            {
                return Err(Denial::InvalidWindow);
            }
        } else if set.state == OofState::Scheduled {
            return Err(Denial::InvalidWindow);
        }
        if set.state != OofState::Disabled && !set.internal.is_some_and(|m| m.enabled) {
            return Err(Denial::InvalidReply);
        }
        for slot in [set.internal, set.external_known, set.external_unknown] {
            self.check_message(slot)?;
        }
        // Compare the original bounded slots, before distinct HTML can
        // collapse to identical text. Disabled drafts cannot evade suppression.
        let audience = set
            .external_audience()
            .map_err(|_| Denial::ExternalDenied)?;
        let has_reply = |slot: Option<Message<'_>>| slot.is_some_and(|m| m.reply.is_some());
        if !self.audiences.all
            && (has_reply(set.external_unknown)
                || (!self.audiences.known && has_reply(set.external_known)))
        {
            return Err(Denial::ExternalDenied);
        }
        if !self.audiences.allows(audience) {
            return Err(Denial::ExternalDenied);
        }
        Ok(audience)
    }
}

fn nanos(seconds: i64) -> Result<i128, Denial> {
    i128::from(seconds)
        .checked_mul(1_000_000_000)
        .ok_or(Denial::InvalidWindow)
}

fn utc_nanos(value: &str) -> Result<i128, Denial> {
    if !(20..=30).contains(&value.len()) || !value.ends_with('Z') {
        return Err(Denial::InvalidWindow);
    }
    rfc3339(value)
        .map(|t| t.as_nanosecond())
        .filter(|&t| t >= 0)
        .ok_or(Denial::InvalidWindow)
}

// Check wire characters too. The existing plain conversion and Settings
// validator separately check the rendered text and all remaining format marks.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub set: Set<'a>,
}

/// Fresh evidence for this binding. The server supplies a stable operation
/// digest across retries and verifies automatic response loop protection.
#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub policy: Policy,
    pub operation_sha256: [u8; 32],
    pub can_set: bool,
    pub loop_protection: bool,
}

/// An administrative session adds constraints to direct owner access.
pub struct Access<'a> {
    pub user: &'a UserPrincipal,
    pub mailbox: &'a MailboxPrincipal,
    pub admin: Option<&'a AdminPrincipal>,
}

// Security column of admin-identity's PERM_CLASSES, including shared reads.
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

#[derive(Clone, Copy)]
struct Admin<'a> {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Principal<'a> {
    domain: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox: MailboxId,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> Access<'a> {
    fn principal(&self) -> Principal<'a> {
        let Self {
            user,
            mailbox,
            admin,
        } = *self;
        Principal {
            domain: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            mailbox: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
            admin: admin.map(|admin| Admin {
                actor: admin.actor(),
                generation: admin.generation(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: admin.global_any(&crate::MAM_WRITE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }
}

impl Principal<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.mailbox != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if let Some(admin) = self.admin {
            if admin.actor != self.actor
                || admin.generation != self.generation
                || admin.admin_scope != Some(binding.tenant_id)
                || admin.roles != 1
                || !admin.unconfined
                || admin.global
                || !admin
                    .classes
                    .is_some_and(|c| c.len() == 1 && c.contains("security"))
                || admin.permissions.len() > SECURITY_PERMISSIONS.len()
                || !admin.permissions.contains("mam.write")
                || admin.permissions.contains("users.impersonate")
                || admin
                    .permissions
                    .iter()
                    .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

struct Operation {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Option<Policy>,
    last_now: i64,
    operations: VecDeque<Operation>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            held_floor: None,
            last_now: 0,
            operations: VecDeque::new(),
        })
    }

    /// Feed committed events even without a clock or settings request.
    /// Success means only that no terminal fence applies.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        let device = evidence.device;
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        for (reason, present) in [
            (Denial::WipePending, wipe),
            (Denial::LegalHold, evidence.legal_hold),
            (Denial::Immutable, evidence.immutable),
            (Denial::Locked, evidence.locked),
            (Denial::Compromised, evidence.compromised),
            (Denial::Revoked, device.state == Some(State::Revoked)),
            (Denial::Disabled, evidence.disabled),
        ] {
            if present || self.closed == Some(reason) {
                self.closed = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use nondecreasing UTC Unix seconds. Never persist the raw request.
    pub fn admit<'a>(
        &mut self,
        access: Access<'_>,
        live: Live,
        request: Request<'a>,
        now: i64,
    ) -> Result<Replacement<'a>, Denial> {
        let (operation, audience) = self.prepare(|| access.principal(), live, request, now)?;
        // Reuse the canonical restricted HTML conversion and validation of
        // the complete replacement. This guard owns the persistent fences.
        let device = live.evidence.device;
        let binding = remote_wipe_ledger::Binding {
            tenant_id: self.binding.tenant_id,
            enrollment: self.binding.enrollment,
        };
        let settings = schedule::Access {
            device: schedule::Device {
                binding,
                state: device.state,
                remote_wipe: device.remote_wipe,
            },
            policy: schedule::Policy {
                tenant_id: binding.tenant_id,
                max_horizon_seconds: MAX_HORIZON_SECONDS,
                max_internal_bytes: MAX_REPLY_BYTES,
                max_external_bytes: MAX_REPLY_BYTES,
                max_external_audience: audience,
            },
            can_set: live.can_set,
            loop_protection: live.loop_protection,
        };
        let replacement = schedule::Guard::new(binding, self.binding.mailbox_id)
            .and_then(|mut guard| {
                guard.set(access.user, access.mailbox, settings, now, request.set)
            })
            .map_err(|reason| match reason {
                schedule::Denial::InvalidWindow => Denial::InvalidWindow,
                schedule::Denial::InvalidReply => Denial::InvalidReply,
                schedule::Denial::ExternalDenied => Denial::ExternalDenied,
                _ => Denial::Forbidden,
            })?;
        self.record(operation, now)?;
        Ok(replacement)
    }

    fn prepare<'a>(
        &mut self,
        principal: impl FnOnce() -> Principal<'a>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(Operation, ExternalAudience), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        principal().authorize(self.binding)?;
        if !live.can_set || (!live.loop_protection && request.set.state != OofState::Disabled) {
            return Err(Denial::Forbidden);
        }
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let floor = live
            .policy
            .tighten(self.binding.tenant_id, self.held_floor)?;
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        // Valid tightening survives a bad payload, but an invalid intersection
        // or clock must leave the prior floor and all replay state intact.
        self.held_floor = Some(floor);
        let key = CtOutput::<Sha256>::new(live.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        let mut replay = false;
        for op in &self.operations {
            replay |= op.expires_at > now && op.key == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        let audience = floor.check_set(request.set, now)?;
        Ok((Operation { key, expires_at }, audience))
    }

    fn record(&mut self, operation: Operation, now: i64) -> Result<(), Denial> {
        // Fixed TTL and monotone admission put every expired key at the front.
        if self.operations.front().is_none_or(|op| op.expires_at > now) {
            if self.operations.len() >= MAX_OPERATIONS {
                return Err(Denial::Capacity);
            }
            self.operations
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
        }
        while self
            .operations
            .front()
            .is_some_and(|op| op.expires_at <= now)
        {
            self.operations.pop_front();
        }
        self.operations.push_back(operation);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_oof_and_settings::Duration;
    use Denial::*;

    const INTERNAL: Audiences = Audiences {
        internal_only: true,
        known: false,
        all: false,
    };
    const ALL: Audiences = Audiences {
        internal_only: true,
        known: true,
        all: true,
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_text_bytes: 4,
        max_html_bytes: 8,
        max_schedule_seconds: 60,
        audiences: ALL,
    };
    const START: &str = "1970-01-01T00:00:01Z";
    const END: &str = "1970-01-01T00:01:01Z";
    const AWAY: Message<'static> = Message {
        enabled: true,
        reply: Some(Reply::Text("Away")),
    };
    const SET: Set<'static> = Set {
        state: OofState::Scheduled,
        duration: Some(Duration {
            start: START,
            end: END,
        }),
        internal: Some(AWAY),
        external_known: None,
        external_unknown: None,
    };

    fn fixture() -> (Guard, Principal<'static>, Live, Request<'static>) {
        let actor = ActorId::new(2).unwrap();
        let binding = Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(actor, 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        };
        let principal = Principal {
            domain: Some(1),
            actor,
            generation: binding.generation,
            mailbox: binding.mailbox_id,
            direct: true,
            admin: None,
        };
        let live = Live {
            evidence: Evidence {
                device: Device {
                    binding,
                    state: Some(State::Allowed),
                    remote_wipe: RemoteWipe::None,
                },
                legal_hold: false,
                immutable: false,
                locked: false,
                compromised: false,
                disabled: false,
            },
            policy: POLICY,
            operation_sha256: [1; 32],
            can_set: true,
            loop_protection: true,
        };
        (
            Guard::new(binding).unwrap(),
            principal,
            live,
            Request { binding, set: SET },
        )
    }

    // Exercise admission and replay bookkeeping with private principal facts.
    fn reserve(
        g: &mut Guard,
        p: Principal<'_>,
        live: Live,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (op, _) = g.prepare(|| p, live, req, now)?;
        g.record(op, now)
    }

    #[test]
    fn foreign_bindings_cannot_install_or_disclose_a_stop() {
        let (mut g, p, mut live, req) = fixture();
        let b = req.binding;
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..b
            }),
            Err(BindingMismatch)
        ));
        assert!(matches!(
            Guard::new(Binding { tenant_id: 0, ..b }),
            Err(BindingMismatch)
        ));
        let owner = p.actor;
        let others = [
            Binding { tenant_id: 9, ..b },
            Binding {
                enrollment: Enrollment::new(ActorId::new(9).unwrap(), 3, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(owner, 9, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(owner, 3, 9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
        ];
        live.evidence.device.remote_wipe = RemoteWipe::Wiped;
        for closed in [false, true] {
            for binding in others {
                let mut foreign = live.evidence;
                foreign.device.binding = binding;
                assert_eq!(g.observe(foreign), Err(BindingMismatch));
                assert_eq!(
                    reserve(&mut g, p, live, Request { binding, ..req }, 0),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    reserve(
                        &mut g,
                        p,
                        Live {
                            evidence: foreign,
                            ..live
                        },
                        req,
                        0
                    ),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.closed, closed.then_some(WipePending));
            assert_eq!(g.observe(live.evidence), Err(WipePending));
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_a_clock_or_grant() {
        let (mut g, p, mut live, req) = fixture();
        let clean = live.evidence;
        live.policy.max_text_bytes = 0;
        live.can_set = false;
        live.evidence.disabled = true;
        assert_eq!(reserve(&mut g, p, live, req, i64::MAX), Err(Disabled));
        live.evidence.device.state = Some(State::Revoked);
        assert_eq!(g.observe(live.evidence), Err(Revoked));
        live.evidence.compromised = true;
        assert_eq!(g.observe(live.evidence), Err(Compromised));
        live.evidence.locked = true;
        assert_eq!(g.observe(live.evidence), Err(Locked));
        live.evidence.immutable = true;
        assert_eq!(g.observe(live.evidence), Err(Immutable));
        live.evidence.legal_hold = true;
        assert_eq!(g.observe(live.evidence), Err(LegalHold));
        assert_eq!(g.observe(clean), Err(LegalHold));
        for (state, remote_wipe) in [
            (Some(State::Revoked), RemoteWipe::Pending),
            (None, RemoteWipe::Acked),
            (Some(State::WipeRequested(None)), RemoteWipe::None),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
            ),
        ] {
            let mut guard = Guard::new(req.binding).unwrap();
            assert_eq!(guard.observe(live.evidence), Err(LegalHold));
            let mut wipe = clean;
            wipe.device.state = state;
            wipe.device.remote_wipe = remote_wipe;
            assert_eq!(guard.observe(wipe), Err(WipePending));
            assert_eq!(guard.observe(clean), Err(WipePending));
        }
    }

    #[test]
    fn owner_and_live_grant_precede_quarantine_policy_clock_and_body() {
        let (mut g, p, good, req) = fixture();
        let mut bad = good;
        bad.policy.tenant_id = 9;
        bad.operation_sha256 = [0; 32];
        for state in [Some(State::Quarantined), Some(State::Allowed), None] {
            bad.evidence.device.state = state;
            for actor in [
                Principal { direct: false, ..p },
                Principal { domain: None, ..p },
                Principal {
                    domain: Some(2),
                    ..p
                },
                Principal {
                    generation: Generation(0),
                    ..p
                },
                Principal {
                    generation: Generation(7),
                    ..p
                },
                Principal {
                    actor: ActorId::new(7).unwrap(),
                    ..p
                },
                Principal {
                    mailbox: MailboxId::new(7).unwrap(),
                    ..p
                },
            ] {
                assert_eq!(reserve(&mut g, actor, bad, req, -1), Err(Forbidden));
            }
            for live in [
                Live {
                    can_set: false,
                    ..bad
                },
                Live {
                    loop_protection: false,
                    ..bad
                },
            ] {
                assert_eq!(reserve(&mut g, p, live, req, -1), Err(Forbidden));
            }
        }
        bad.evidence.device.state = Some(State::Quarantined);
        assert_eq!(g.observe(bad.evidence), Ok(()));
        assert_eq!(reserve(&mut g, p, bad, req, -1), Err(Quarantined));
        for state in [None, Some(State::Blocked)] {
            bad.evidence.device.state = state;
            assert_eq!(reserve(&mut g, p, bad, req, 0), Err(DeviceNotAllowed));
        }
        assert_eq!(reserve(&mut g, p, good, req, 0), Ok(()));
    }

    #[test]
    fn security_permissions_match_perm_classes() {
        let (_, tail) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn admin_requires_one_local_unconfined_security_role_with_a_permission_subset() {
        let (mut g, p, mut live, req) = fixture();
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let security = set(&["security"]);
        let perms = set(&["mam.write", "users.read"]);
        let a = Admin {
            actor: p.actor,
            generation: p.generation,
            admin_scope: p.domain,
            unconfined: true,
            roles: 1,
            global: false,
            classes: Some(&security),
            permissions: &perms,
        };
        live.evidence.device.state = Some(State::Quarantined);
        for admin in [
            Admin {
                actor: ActorId::new(9).unwrap(),
                ..a
            },
            Admin {
                generation: Generation(9),
                ..a
            },
            Admin {
                admin_scope: None,
                ..a
            },
            Admin {
                admin_scope: Some(9),
                ..a
            },
            Admin { roles: 0, ..a },
            Admin { roles: 2, ..a },
            Admin { global: true, ..a },
            Admin {
                unconfined: false,
                ..a
            },
            Admin { classes: None, ..a },
            Admin {
                classes: Some(&set(&["audit"])),
                ..a
            },
            Admin {
                classes: Some(&set(&["security", "audit"])),
                ..a
            },
            Admin {
                permissions: &set(&["users.read"]),
                ..a
            },
            Admin {
                permissions: &set(&["mam.write", "users.impersonate"]),
                ..a
            },
            Admin {
                permissions: &set(&["mam.write", "mam.read"]),
                ..a
            },
            Admin {
                permissions: &set(&["mam.write", "unknown"]),
                ..a
            },
        ] {
            let actor = Principal {
                admin: Some(admin),
                ..p
            };
            assert_eq!(reserve(&mut g, actor, live, req, -1), Err(Forbidden));
        }
        for permissions in [&perms, &set(SECURITY_PERMISSIONS)] {
            let actor = Principal {
                admin: Some(Admin { permissions, ..a }),
                ..p
            };
            assert_eq!(reserve(&mut g, actor, live, req, 0), Err(Quarantined));
        }
    }

    #[test]
    fn disjoint_valid_policy_cannot_wedge_the_floor_advance_time_or_evict_keys() {
        let (mut g, p, mut live, req) = fixture();
        live.policy.audiences = INTERNAL;
        assert_eq!(reserve(&mut g, p, live, req, 0), Ok(()));
        let mut disjoint = live;
        disjoint.policy.audiences = Audiences {
            internal_only: false,
            ..ALL
        };
        disjoint.policy.max_text_bytes = 1;
        assert!(disjoint.policy.tighten(1, None).is_ok());
        assert_eq!(
            reserve(&mut g, p, disjoint, req, REPLAY_SECONDS),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == Some(live.policy));
        assert_eq!(g.last_now, 0);
        assert_eq!(reserve(&mut g, p, live, req, 1), Err(Replay));
        live.operation_sha256 = [2; 32];
        assert_eq!(reserve(&mut g, p, live, req, 1), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_install_tighter_limits() {
        let (mut g, p, live, req) = fixture();
        let tight = Policy {
            max_text_bytes: 1,
            audiences: INTERNAL,
            ..POLICY
        };
        for policy in [
            Policy {
                tenant_id: 2,
                ..tight
            },
            Policy {
                max_text_bytes: 0,
                ..tight
            },
            Policy {
                max_text_bytes: MAX_REPLY_BYTES + 1,
                ..tight
            },
            Policy {
                max_html_bytes: 0,
                ..tight
            },
            Policy {
                max_html_bytes: usize::MAX,
                ..tight
            },
            Policy {
                max_schedule_seconds: 0,
                ..tight
            },
            Policy {
                max_schedule_seconds: i64::MAX,
                ..tight
            },
            Policy {
                audiences: Audiences {
                    internal_only: false,
                    ..INTERNAL
                },
                ..tight
            },
        ] {
            assert_eq!(
                reserve(&mut g, p, Live { policy, ..live }, req, 99),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                reserve(
                    &mut g,
                    p,
                    Live {
                        policy: tight,
                        ..live
                    },
                    req,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor.is_none());
        assert_eq!(reserve(&mut g, p, live, req, 1), Ok(()));
        assert_eq!(
            reserve(
                &mut g,
                p,
                Live {
                    policy: tight,
                    ..live
                },
                req,
                0
            ),
            Err(InvalidClock)
        );
        assert!(g.held_floor == Some(POLICY));
    }

    #[test]
    fn held_suppression_survives_denial_and_later_relaxation_even_for_drafts() {
        let (mut g, p, live, req) = fixture();
        let mut tight = live;
        tight.policy.audiences = INTERNAL;
        let mut ext = req;
        ext.set.external_known = Some(AWAY);
        assert_eq!(reserve(&mut g, p, tight, ext, 2), Err(ExternalDenied));
        assert_eq!(reserve(&mut g, p, live, ext, 2), Err(ExternalDenied));
        ext.set.external_unknown = Some(AWAY);
        assert_eq!(reserve(&mut g, p, live, ext, 2), Err(ExternalDenied));
        ext.set.external_known = None;
        ext.set.external_unknown = Some(Message {
            enabled: false,
            ..AWAY
        });
        ext.set.state = OofState::Disabled;
        assert_eq!(reserve(&mut g, p, live, ext, 2), Err(ExternalDenied));
        assert_eq!(reserve(&mut g, p, live, req, 1), Ok(()));
    }

    #[test]
    fn audience_is_the_exact_intersection_and_unknown_cannot_widen_known() {
        let known = Set {
            external_known: Some(AWAY),
            ..SET
        };
        let both = Set {
            external_unknown: Some(AWAY),
            ..known
        };
        let prior = Policy {
            audiences: Audiences { all: false, ..ALL },
            ..POLICY
        };
        let current = Policy {
            audiences: Audiences {
                internal_only: false,
                ..ALL
            },
            ..POLICY
        };
        let floor = current.tighten(1, Some(prior)).unwrap();
        assert_eq!(floor.check_set(known, 0), Ok(ExternalAudience::Known));
        assert_eq!(floor.check_set(SET, 0), Err(ExternalDenied));
        assert_eq!(floor.check_set(both, 0), Err(ExternalDenied));
        assert_eq!(POLICY.check_set(both, 0), Ok(ExternalAudience::All));
        for external_known in [
            None,
            Some(Message {
                enabled: true,
                reply: Some(Reply::Text("Out")),
            }),
        ] {
            assert_eq!(
                POLICY.check_set(
                    Set {
                        external_known,
                        ..both
                    },
                    0
                ),
                Err(ExternalDenied)
            );
        }
    }

    #[test]
    fn schedule_uses_exact_duration_and_exclusive_end() {
        let floor = POLICY
            .tighten(
                1,
                Some(Policy {
                    max_schedule_seconds: 59,
                    ..POLICY
                }),
            )
            .unwrap();
        assert_eq!(floor.check_set(SET, 1), Err(InvalidWindow));
        assert_eq!(POLICY.check_set(SET, 60), Ok(ExternalAudience::None));
        assert_eq!(POLICY.check_set(SET, 61), Err(InvalidWindow));
        assert_eq!(
            POLICY.check_set(
                Set {
                    duration: None,
                    ..SET
                },
                1
            ),
            Err(InvalidWindow)
        );
        for (start, end) in [
            (END, END),
            (END, START),
            ("1969-12-31T23:59:59Z", START),
            ("1970-02-30T00:00:01Z", END),
            (START, "1970-01-01T00:01:01.000000001Z"),
            ("1970-01-01T00:00:00.999999999Z", END),
            (START, "1970-01-01T00:01:01+00:00"),
        ] {
            assert_eq!(
                POLICY.check_set(
                    Set {
                        duration: Some(Duration { start, end }),
                        ..SET
                    },
                    1
                ),
                Err(InvalidWindow)
            );
        }
    }

    #[test]
    fn raw_limits_count_utf8_and_markup_before_conversion_even_in_drafts() {
        let slot = |reply| {
            Some(Message {
                enabled: true,
                reply: Some(reply),
            })
        };
        let floor = Policy {
            max_text_bytes: 20,
            max_html_bytes: 20,
            ..POLICY
        }
        .tighten(1, Some(POLICY))
        .unwrap();
        assert_eq!(floor.check_message(slot(Reply::Text("éé"))), Ok(()));
        assert_eq!(
            floor.check_message(slot(Reply::HtmlNeedsSanitization("<b>x</b>"))),
            Ok(())
        );
        for reply in [
            Reply::Text("éé!"),
            Reply::HtmlNeedsSanitization("<b>xx</b>"),
        ] {
            let draft = Some(Message {
                enabled: false,
                reply: Some(reply),
            });
            for set in [
                Set {
                    internal: slot(reply),
                    ..SET
                },
                Set {
                    external_known: draft,
                    ..SET
                },
                Set {
                    external_unknown: draft,
                    ..SET
                },
            ] {
                assert_eq!(floor.check_set(set, 0), Err(InvalidReply));
            }
        }
        assert_eq!(
            floor.check_message(slot(Reply::Text("    "))),
            Err(InvalidReply)
        );
        assert_eq!(
            floor.check_message(Some(Message {
                enabled: true,
                reply: None
            })),
            Err(InvalidReply)
        );
    }

    #[test]
    fn controls_invisibles_and_diagnostics_are_safe_for_both_representations() {
        let policy = Policy {
            max_text_bytes: 100,
            max_html_bytes: 100,
            ..POLICY
        };
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{200b}',
            '\u{200e}',
            '\u{202e}',
            '\u{2066}',
            '\u{202f}',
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
            let raw = format!("private{c}person@example.invalid");
            for reply in [Reply::Text(&raw), Reply::HtmlNeedsSanitization(&raw)] {
                let result = policy.check_message(Some(Message {
                    enabled: false,
                    reply: Some(reply),
                }));
                assert_eq!(format!("{result:?}"), "Err(InvalidReply)");
            }
        }
    }

    #[test]
    fn replay_is_per_operation_and_failed_future_attempts_never_evict() {
        let (mut g, p, live, req) = fixture();
        let second = Live {
            operation_sha256: [2; 32],
            ..live
        };
        assert_eq!(
            reserve(
                &mut g,
                p,
                Live {
                    operation_sha256: [0; 32],
                    ..live
                },
                req,
                0
            ),
            Err(InvalidOperation)
        );
        assert_eq!(reserve(&mut g, p, live, req, 0), Ok(()));
        assert_eq!(reserve(&mut g, p, second, req, 1), Ok(()));
        assert_eq!(reserve(&mut g, p, live, req, 61), Err(InvalidWindow));
        assert_eq!(reserve(&mut g, p, live, req, 59), Err(Replay));
        assert_eq!(reserve(&mut g, p, live, req, 60), Ok(()));
        assert_eq!(reserve(&mut g, p, second, req, 60), Err(Replay));
        assert_eq!(g.operations.len(), 2);
    }

    #[test]
    fn full_cache_reuses_expired_slots_without_evicting_live_keys() {
        use sha2::Digest as _;

        let (mut g, p, mut live, req) = fixture();
        for i in 1..=MAX_OPERATIONS {
            live.operation_sha256 = Sha256::digest(i.to_le_bytes()).into();
            reserve(&mut g, p, live, req, 0).unwrap();
        }
        live.operation_sha256 = [2; 32];
        assert_eq!(reserve(&mut g, p, live, req, 1), Err(Capacity));
        assert_eq!(g.operations.len(), MAX_OPERATIONS);
        assert_eq!(reserve(&mut g, p, live, req, REPLAY_SECONDS), Ok(()));
        assert_eq!(g.operations.len(), 1);
    }
}
