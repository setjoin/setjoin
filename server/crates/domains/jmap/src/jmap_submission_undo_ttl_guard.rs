//! Process-local RFC 8621 §7 undoStatus for one personal account generation.
//! Serialize registration, cancellation and dispatch through the same guard.
//! Sample time and fresh evidence under that lock. Only a successful Dispatch
//! grants a single send attempt. The reducer owns the durable claim and must
//! reconcile outstanding work on restart, missed dispatch or uncertain commit.
//! Never reconstruct a pending submission from a retry.
#![forbid(unsafe_code)]

pub use crate::jmap_submission_undo_guard::{UndoStatus, MAX_HOLD_SECS, MAX_PENDING_PER_ACCOUNT};
pub use crate::submission_rate_guard::{MAX_EVENTS, MAX_WINDOW_SECS};
use setjoin_authz::{
    principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

// Last whole second representable by a four-digit JMAP UTCDate.
const MAX_DATE: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    /// Include due submissions awaiting a dispatch claim.
    pub max_pending: usize,
    /// Ceiling for new holds. An accepted sendAt cannot be retimed.
    pub max_hold_secs: i64,
    /// Maximum dispatch claims in (now - window_secs, now].
    pub max_sends: usize,
    pub window_secs: i64,
    /// Allowed transitions out of pending. Cancel-only drains existing work.
    pub allow_cancel: bool,
    pub allow_dispatch: bool,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_PENDING_PER_ACCOUNT).contains(&self.max_pending)
            || !(0..=MAX_HOLD_SECS).contains(&self.max_hold_secs)
            || !(1..=MAX_EVENTS).contains(&self.max_sends)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(self.allow_cancel || self.allow_dispatch)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        Self {
            tenant_id: self.tenant_id,
            max_pending: self.max_pending.min(live.max_pending),
            max_hold_secs: self.max_hold_secs.min(live.max_hold_secs),
            max_sends: self.max_sends.min(live.max_sends),
            window_secs: self.window_secs.max(live.window_secs),
            allow_cancel: self.allow_cancel && live.allow_cancel,
            allow_dispatch: self.allow_dispatch && live.allow_dispatch,
        }
        .validate(self.tenant_id)
    }
}

/// Trusted account evidence. Deliver terminal facts even without a usable
/// principal, clock, submission or policy. Quarantine is transient.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    /// Independently recomputed over the unique server key, original
    /// acceptance second, delay, message and full effective envelope.
    pub submission_sha256: Digest,
    /// Authoritative row status. A client patch is only a requested action.
    pub undo_status: UndoStatus,
    pub accepted_at: i64,
    pub hold_secs: i64,
}

#[derive(Clone, Copy)]
pub enum Action {
    Register,
    Cancel,
    Dispatch,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub submission_sha256: Digest,
    pub action: Action,
}

/// Internal classifications only. Never return identifiers or pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    InvalidHold,
    TransitionDenied,
    Replay,
    PendingLimit,
    SendLimit,
    Capacity,
    WindowClosed,
    StillHeld,
}

// Exact system column of roles::PERM_CLASSES, including shared reads.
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
struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

/// Sealed projections from one admission. An administrative session still
/// needs direct owner authority and a live tenant-scoped pipeline grant.
pub struct Proof<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
    signed_admin: bool,
    signed_permissions: &'a [String],
    admin: Option<Admin<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        session: &'a AuthContext,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: session.user_id() == user.user().get()
                && session.mailbox_id() == mailbox.mailbox().get()
                && session
                    .signed_domain_scope()
                    .is_none_or(|id| Some(id) == user.domain_id())
                && !session.is_guest()
                && !session.mailbox_blocked()
                && session.actor_id().is_none()
                && !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.authority().can_submit(),
            signed_admin: session.signed_admin(),
            signed_permissions: session.signed_permissions(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.account != binding.account_id
            || self.user.1 == Generation(0)
            || self.mailbox_actor != self.user
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let signed = self.signed_permissions;
        let admin = match (self.signed_admin, self.admin) {
            (false, None) if signed.is_empty() && self.user.1 == binding.generation => {
                return Ok(())
            }
            (true, Some(admin)) => admin,
            _ => return Err(Denial::Forbidden),
        };
        // The admin generation identifies the calling session. The account
        // generation was matched independently against both bindings.
        let classes = admin.classes.ok_or(Denial::Forbidden)?;
        if admin.actor != self.user
            || admin.admin_scope != Some(binding.tenant_id)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || classes.len() != 1
            || !classes.contains("system")
            || admin.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !admin.permissions.contains("mail.pipeline")
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || signed.len() > admin.permissions.len()
            || signed
                .iter()
                .any(|p| p.len() > 64 || !admin.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

struct Entry {
    pin: Pin,
    accepted_at: i64,
    send_at: i64,
    status: UndoStatus,
    // Only dispatch consumes a send slot. Retain the key for one maximum
    // window after the later of scheduled and actual dispatch.
    dispatched_at: Option<i64>,
}

impl Entry {
    fn set_status(&mut self, status: UndoStatus, now: i64) {
        self.status = status;
        self.dispatched_at = (status == UndoStatus::Final).then_some(now);
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry>,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy.validate(binding.tenant_id)?,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// Clockless account evidence only. Apply submission status through
    /// `apply` with a verified pin and live authority. Success grants no action.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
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

    /// Register once at acceptance. A late cancellation fences rollback
    /// even when the dispatch worker has yet to claim the submission.
    pub fn apply(
        &mut self,
        proof: Proof<'_>,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<UndoStatus, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        proof.authorize(self.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let send_at = self.refresh(live, now)?;
        let pin = Pin::new(request.submission_sha256.0.into());
        if pin == Pin::new([0; 32].into()) || pin != Pin::new(live.submission_sha256.0.into()) {
            return Err(Denial::InvalidDigest);
        }
        if live.undo_status != UndoStatus::Pending {
            // A durable winner closes this key even if the next read is stale.
            // Charge a previously pending send at first observation.
            if let Some(entry) = self.entries.iter_mut().find(|e| e.pin == pin) {
                if entry.status == UndoStatus::Pending {
                    entry.set_status(live.undo_status, now);
                }
            } else if live.accepted_at == now {
                // Only a same-second retry could still pass registration.
                self.record(pin, send_at, now, live.undo_status)?;
            }
            return Err(Denial::TransitionDenied);
        }
        self.transition(request.action, pin, live, send_at, now)
    }

    fn refresh(&mut self, live: Live, now: i64) -> Result<i64, Denial> {
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let cutoff = now
            .checked_sub(MAX_WINDOW_SECS)
            .ok_or(Denial::InvalidTime)?;
        if !(0..=now).contains(&live.accepted_at) {
            return Err(Denial::InvalidTime);
        }
        if !(0..=MAX_HOLD_SECS).contains(&live.hold_secs) {
            return Err(Denial::InvalidHold);
        }
        let send_at = live
            .accepted_at
            .checked_add(live.hold_secs)
            .filter(|&at| at <= MAX_DATE)
            .ok_or(Denial::InvalidTime)?;

        // Preserve history for a later window increase. Unclaimed work past
        // this horizon needs durable reconciliation, never a fresh TTL.
        self.held_floor = policy;
        self.last_now = now;
        self.entries
            .retain(|e| e.send_at > cutoff || e.dispatched_at.is_some_and(|at| at > cutoff));
        Ok(send_at)
    }

    fn transition(
        &mut self,
        action: Action,
        pin: Pin,
        live: Live,
        send_at: i64,
        now: i64,
    ) -> Result<UndoStatus, Denial> {
        let policy = self.held_floor;
        match action {
            Action::Register => {
                if self.entries.iter().any(|entry| entry.pin == pin) {
                    return Err(Denial::Replay);
                }
                if live.accepted_at != now {
                    return Err(Denial::InvalidTime);
                }
                if !policy.allow_dispatch {
                    return Err(Denial::TransitionDenied);
                }
                if live.hold_secs > policy.max_hold_secs {
                    return Err(Denial::InvalidHold);
                }
                if self
                    .entries
                    .iter()
                    .filter(|e| e.status == UndoStatus::Pending)
                    .count()
                    >= policy.max_pending
                {
                    return Err(Denial::PendingLimit);
                }
                self.record(pin, send_at, now, UndoStatus::Pending)?;
                Ok(UndoStatus::Pending)
            }
            Action::Cancel => {
                if !policy.allow_cancel {
                    return Err(Denial::TransitionDenied);
                }
                let entry = self.pending(pin, live.accepted_at, send_at)?;
                if now >= entry.send_at {
                    return Err(Denial::WindowClosed);
                }
                entry.set_status(UndoStatus::Canceled, now);
                Ok(entry.status)
            }
            Action::Dispatch => {
                if !policy.allow_dispatch {
                    return Err(Denial::TransitionDenied);
                }
                let since = now
                    .checked_sub(policy.window_secs)
                    .ok_or(Denial::InvalidTime)?;
                let sends = self
                    .entries
                    .iter()
                    .filter(|e| e.dispatched_at.is_some_and(|at| at > since))
                    .count();
                let entry = self.pending(pin, live.accepted_at, send_at)?;
                if now < entry.send_at {
                    return Err(Denial::StillHeld);
                }
                if sends >= policy.max_sends {
                    return Err(Denial::SendLimit);
                }
                entry.set_status(UndoStatus::Final, now);
                Ok(entry.status)
            }
        }
    }

    fn pending(&mut self, pin: Pin, accepted_at: i64, send_at: i64) -> Result<&mut Entry, Denial> {
        self.entries
            .iter_mut()
            .find(|e| {
                e.pin == pin
                    && e.status == UndoStatus::Pending
                    && e.accepted_at == accepted_at
                    && e.send_at == send_at
            })
            .ok_or(Denial::TransitionDenied)
    }

    fn record(
        &mut self,
        pin: Pin,
        send_at: i64,
        now: i64,
        status: UndoStatus,
    ) -> Result<(), Denial> {
        if self.entries.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            pin,
            accepted_at: now,
            send_at,
            status,
            dispatched_at: (status == UndoStatus::Final).then_some(now),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Cancel, Dispatch, Register};
    use Denial::*;
    use UndoStatus::{Canceled, Final, Pending};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_pending: 2,
        max_hold_secs: MAX_HOLD_SECS,
        max_sends: 2,
        window_secs: 5,
        allow_cancel: true,
        allow_dispatch: true,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    fn owner() -> Proof<'static> {
        let actor = (ActorId::new(4).unwrap(), binding().generation);
        Proof {
            domain: Some(1),
            user: actor,
            mailbox_actor: actor,
            account: binding().account_id,
            direct_owner: true,
            signed_admin: false,
            signed_permissions: &[],
            admin: None,
        }
    }

    fn live(key: u8) -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(POLICY),
            submission_sha256: Digest([key; 32]),
            undo_status: Pending,
            accepted_at: 0,
            hold_secs: 10,
        }
    }

    fn request(live: Live, action: Action) -> Request {
        Request {
            binding: live.binding,
            submission_sha256: live.submission_sha256,
            action,
        }
    }

    fn apply(g: &mut Guard, live: Live, action: Action, now: i64) -> Result<UndoStatus, Denial> {
        g.apply(owner(), live, request(live, action), now)
    }

    #[test]
    fn cancel_wins_only_before_send_at_and_frees_only_its_slot() {
        let mut g = guard();
        let a = live(1);
        let b = live(2);
        assert_eq!(apply(&mut g, a, Cancel, 0), Err(TransitionDenied));
        assert_eq!(apply(&mut g, a, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, b, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, live(3), Register, 0), Err(PendingLimit));
        assert_eq!(apply(&mut g, a, Register, 5), Err(Replay));
        assert_eq!(apply(&mut g, a, Dispatch, 9), Err(StillHeld));
        assert_eq!(apply(&mut g, a, Cancel, 9), Ok(Canceled));
        assert_eq!(apply(&mut g, a, Cancel, 9), Err(TransitionDenied));
        let c = Live {
            accepted_at: 9,
            ..live(3)
        };
        assert_eq!(apply(&mut g, c, Register, 9), Ok(Pending));
        assert_eq!(apply(&mut g, a, Dispatch, 10), Err(TransitionDenied));
        assert_eq!(apply(&mut g, b, Dispatch, 10), Ok(Final));
        assert_eq!(apply(&mut g, c, Cancel, 10), Ok(Canceled));
    }

    #[test]
    fn durable_winner_blocks_only_that_key_even_if_pending_is_replayed() {
        for undo_status in [Canceled, Final] {
            let mut g = guard();
            let a = live(1);
            let closed = Live { undo_status, ..a };
            let b = live(2);
            assert_eq!(apply(&mut g, a, Register, 0), Ok(Pending));
            assert_eq!(apply(&mut g, b, Register, 0), Ok(Pending));
            assert_eq!(apply(&mut g, closed, Cancel, 1), Err(TransitionDenied));
            assert_eq!(apply(&mut g, a, Cancel, 1), Err(TransitionDenied));
            assert_eq!(apply(&mut g, a, Dispatch, 10), Err(TransitionDenied));
            assert_eq!(apply(&mut g, b, Dispatch, 10), Ok(Final));

            let mut g = guard();
            assert_eq!(apply(&mut g, closed, Register, 0), Err(TransitionDenied));
            assert_eq!(apply(&mut g, a, Register, 0), Err(Replay));
        }
    }

    #[test]
    fn a_failed_digest_check_does_not_drop_a_valid_tightening() {
        let mut g = guard();
        let tight = Policy {
            max_hold_secs: 0,
            ..POLICY
        };
        let row = Live {
            policy: Some(tight),
            ..live(1)
        };
        assert_eq!(
            g.apply(owner(), row, request(live(2), Register), 0),
            Err(InvalidDigest)
        );
        assert_eq!(apply(&mut g, live(1), Register, 0), Err(InvalidHold));
        assert!(g.entries.is_empty());
    }

    #[test]
    fn late_cancel_fences_clock_rollback_and_dispatch_is_single_use() {
        for hold_secs in [0, 1, MAX_HOLD_SECS] {
            let mut g = guard();
            let item = Live {
                accepted_at: 5,
                hold_secs,
                ..live(1)
            };
            let deadline = 5 + hold_secs;
            assert_eq!(apply(&mut g, item, Register, 5), Ok(Pending));
            assert_eq!(apply(&mut g, item, Cancel, deadline), Err(WindowClosed));
            assert_eq!(apply(&mut g, item, Cancel, deadline - 1), Err(InvalidTime));
            assert_eq!(apply(&mut g, item, Dispatch, deadline), Ok(Final));
            for action in [Cancel, Dispatch] {
                assert_eq!(apply(&mut g, item, action, deadline), Err(TransitionDenied));
            }
            assert_eq!(apply(&mut g, item, Register, deadline), Err(Replay));
        }
    }

    #[test]
    fn zero_mismatch_and_retiming_never_claim_a_submission() {
        let mut g = guard();
        let item = live(1);
        for action in [Register, Cancel, Dispatch] {
            for (row, key) in [(0, 0), (0, 1), (1, 0), (1, 2)] {
                assert_eq!(
                    g.apply(owner(), live(row), request(live(key), action), 0),
                    Err(InvalidDigest)
                );
            }
        }
        assert_eq!(apply(&mut g, item, Register, 0), Ok(Pending));
        for bad in [
            Live {
                hold_secs: 0,
                ..item
            },
            Live {
                accepted_at: 1,
                hold_secs: 9,
                ..item
            },
            live(2),
        ] {
            assert_eq!(apply(&mut g, bad, Dispatch, 1), Err(TransitionDenied));
        }
        assert_eq!(apply(&mut g, item, Dispatch, 10), Ok(Final));
    }

    #[test]
    fn every_binding_component_precedes_terminal_and_quarantine_checks() {
        let b = binding();
        let revoked = Live {
            revoked: true,
            ..live(1)
        };
        for foreign in [
            Binding { tenant_id: 7, ..b },
            Binding {
                account_id: MailboxId::new(7).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(7),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Live {
                binding: foreign,
                ..revoked
            };
            let req = request(other, Register);
            assert_eq!(g.observe(other), Err(Forbidden));
            assert_eq!(g.apply(owner(), revoked, req, 0), Err(Forbidden));
            assert_eq!(
                g.apply(owner(), other, request(live(1), Register), 0),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live(1)), Ok(()));
            let quarantine = Live {
                quarantined: true,
                ..live(1)
            };
            assert_eq!(g.apply(owner(), quarantine, req, 0), Err(Forbidden));
            assert_eq!(g.observe(revoked), Err(Revoked));
            assert_eq!(g.apply(owner(), live(1), req, 0), Err(Forbidden));
            assert_eq!(g.observe(other), Err(Forbidden));
        }
        for bad in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding { tenant_id: 0, ..b },
        ] {
            assert!(matches!(Guard::new(bad, POLICY), Err(Forbidden)));
        }
    }

    #[test]
    fn clockless_observations_upgrade_and_never_downgrade() {
        let mut g = guard();
        let mut bad = Live {
            policy: None,
            quarantined: true,
            ..live(0)
        };
        bad.disabled = true;
        assert_eq!(g.observe(bad), Err(Disabled));
        bad.revoked = true;
        assert_eq!(g.observe(bad), Err(Revoked));
        bad.compromised = true;
        let guest = Proof {
            direct_owner: false,
            ..owner()
        };
        assert_eq!(
            g.apply(guest, bad, request(bad, Dispatch), -1),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..live(2)
            }),
            Err(Compromised)
        );
        bad.locked = true;
        assert_eq!(g.observe(bad), Err(Locked));
        bad.immutable = true;
        assert_eq!(g.observe(bad), Err(Immutable));
        bad.legal_hold = true;
        assert_eq!(g.observe(bad), Err(LegalHold));
        assert_eq!(apply(&mut g, live(2), Register, 0), Err(LegalHold));
    }

    #[test]
    fn direct_owner_authorization_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let bad = Live {
            policy: None,
            quarantined: true,
            ..live(0)
        };
        let stale = (owner().user.0, Generation(7));
        assert_eq!(g.observe(bad), Ok(()));
        for proof in [
            Proof {
                domain: None,
                ..owner()
            },
            Proof {
                domain: Some(7),
                ..owner()
            },
            Proof {
                direct_owner: false,
                ..owner()
            },
            Proof {
                account: MailboxId::new(7).unwrap(),
                ..owner()
            },
            Proof {
                mailbox_actor: stale,
                ..owner()
            },
            Proof {
                mailbox_actor: stale,
                user: stale,
                ..owner()
            },
            Proof {
                signed_admin: true,
                ..owner()
            },
            Proof {
                signed_permissions: &["mail.pipeline".to_owned()],
                ..owner()
            },
        ] {
            assert_eq!(
                g.apply(proof, bad, request(bad, Dispatch), i64::MAX),
                Err(Forbidden)
            );
        }
        assert_eq!(apply(&mut g, bad, Dispatch, -1), Err(Quarantined));
        assert_eq!(apply(&mut g, live(1), Register, 0), Ok(Pending));
    }

    #[test]
    fn scoped_pipeline_requires_an_independent_matching_session_and_exact_sod() {
        let actor = (owner().user.0, Generation(8));
        let system = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let admin = Admin {
            actor,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&system),
            permissions: &permissions,
        };
        fn check(
            actor: (ActorId, Generation),
            admin: Admin<'_>,
            signed: &[String],
        ) -> Result<(), Denial> {
            Proof {
                user: actor,
                mailbox_actor: actor,
                signed_admin: true,
                signed_permissions: signed,
                admin: Some(admin),
                ..owner()
            }
            .authorize(binding())
        }
        let signed = ["mail.pipeline".to_owned()];
        assert_eq!(check(actor, admin, &signed), Ok(()));
        let zero = (actor.0, Generation(0));
        assert_eq!(
            check(
                zero,
                Admin {
                    actor: zero,
                    ..admin
                },
                &signed
            ),
            Err(Forbidden)
        );
        for bad in [
            Admin {
                actor: owner().user,
                ..admin
            },
            Admin {
                admin_scope: None,
                ..admin
            },
            Admin {
                admin_scope: Some(7),
                ..admin
            },
            Admin { roles: 0, ..admin },
            Admin { roles: 2, ..admin },
            Admin {
                global: true,
                ..admin
            },
            Admin {
                unconfined: false,
                ..admin
            },
            Admin {
                classes: None,
                ..admin
            },
            Admin {
                classes: Some(&mixed),
                ..admin
            },
        ] {
            assert_eq!(check(actor, bad, &signed), Err(Forbidden));
        }
        assert_eq!(
            check(actor, admin, &["users.read".to_owned()]),
            Err(Forbidden)
        );
        for extra in ["users.impersonate", "mail.security", "mail.unknown"] {
            let grants = BTreeSet::from(["mail.pipeline".to_owned(), extra.to_owned()]);
            assert_eq!(
                check(
                    actor,
                    Admin {
                        permissions: &grants,
                        ..admin
                    },
                    &signed
                ),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn system_permissions_match_the_issuer_including_shared_reads() {
        let table = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn tightening_survives_refusal_and_stale_looser_policy_on_every_field() {
        let mut g = guard();
        let first = live(1);
        let tight = Policy {
            max_pending: 1,
            max_hold_secs: 2,
            max_sends: 1,
            window_secs: 20,
            allow_cancel: false,
            ..POLICY
        };
        let denied = Live {
            policy: Some(tight),
            ..live(2)
        };
        assert_eq!(apply(&mut g, first, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, denied, Register, 0), Err(InvalidHold));
        assert_eq!(apply(&mut g, live(2), Register, 0), Err(InvalidHold));
        let immediate = Live {
            hold_secs: 0,
            ..live(2)
        };
        assert_eq!(apply(&mut g, immediate, Register, 0), Err(PendingLimit));
        assert_eq!(apply(&mut g, first, Cancel, 1), Err(TransitionDenied));
        // Never accelerate an agreed sendAt when lowering the hold ceiling.
        assert_eq!(apply(&mut g, first, Dispatch, 2), Err(StillHeld));
        assert_eq!(apply(&mut g, first, Dispatch, 10), Ok(Final));
        let next = Live {
            accepted_at: 15,
            ..immediate
        };
        assert_eq!(apply(&mut g, next, Register, 15), Ok(Pending));
        assert_eq!(apply(&mut g, next, Dispatch, 29), Err(SendLimit));
        assert_eq!(apply(&mut g, next, Dispatch, 30), Ok(Final));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn a_longer_window_still_sees_sends_outside_the_prior_window() {
        let mut g = guard();
        let first = Live {
            hold_secs: 0,
            ..live(1)
        };
        let second = Live {
            accepted_at: 10,
            hold_secs: 0,
            ..live(2)
        };
        assert_eq!(apply(&mut g, first, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, first, Dispatch, 0), Ok(Final));
        assert_eq!(apply(&mut g, second, Register, 10), Ok(Pending));
        let tight = Policy {
            max_sends: 1,
            window_secs: 15,
            ..POLICY
        };
        let send = Live {
            policy: Some(tight),
            ..second
        };
        assert_eq!(apply(&mut g, send, Dispatch, 10), Err(SendLimit));
        assert_eq!(apply(&mut g, second, Cancel, 10), Err(WindowClosed));
        assert_eq!(apply(&mut g, second, Dispatch, 15), Ok(Final));
    }

    #[test]
    fn disjoint_transitions_cannot_change_floor_clock_or_replay_history() {
        let mut g = guard();
        let cancel_only = Policy {
            allow_dispatch: false,
            ..POLICY
        };
        let dispatch_only = Policy {
            allow_cancel: false,
            max_pending: 1,
            ..POLICY
        };
        let first = live(1);
        let second = live(2);
        assert_eq!(apply(&mut g, first, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, second, Register, 0), Ok(Pending));
        let drain = Live {
            policy: Some(cancel_only),
            ..first
        };
        assert_eq!(apply(&mut g, drain, Cancel, 1), Ok(Canceled));
        let conflict = Live {
            policy: Some(dispatch_only),
            ..second
        };
        assert_eq!(
            apply(&mut g, conflict, Dispatch, MAX_DATE),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == cancel_only);
        assert_eq!((g.last_now, g.entries.len()), (1, 2));
        assert_eq!(apply(&mut g, first, Register, 1), Err(Replay));
        assert_eq!(apply(&mut g, second, Dispatch, 1), Err(TransitionDenied));
        assert_eq!(apply(&mut g, second, Cancel, 1), Ok(Canceled));
    }

    #[test]
    fn invalid_policy_and_extreme_times_never_poison_floor_or_clock() {
        let mut g = guard();
        let tight = Policy {
            max_pending: 1,
            ..POLICY
        };
        let first = live(1);
        assert_eq!(apply(&mut g, first, Register, 0), Ok(Pending));
        for policy in [
            None,
            Some(Policy {
                tenant_id: 7,
                ..tight
            }),
            Some(Policy {
                max_pending: 0,
                ..tight
            }),
            Some(Policy {
                max_pending: usize::MAX,
                ..tight
            }),
            Some(Policy {
                max_sends: 0,
                ..tight
            }),
            Some(Policy {
                max_sends: usize::MAX,
                ..tight
            }),
            Some(Policy {
                window_secs: 0,
                ..tight
            }),
            Some(Policy {
                window_secs: i64::MAX,
                ..tight
            }),
            Some(Policy {
                max_hold_secs: -1,
                ..tight
            }),
            Some(Policy {
                max_hold_secs: MAX_HOLD_SECS + 1,
                ..tight
            }),
            Some(Policy {
                allow_dispatch: false,
                allow_cancel: false,
                ..tight
            }),
        ] {
            assert_eq!(
                apply(&mut g, Live { policy, ..first }, Dispatch, MAX_DATE),
                Err(InvalidPolicy)
            );
        }
        let item = Live {
            policy: Some(tight),
            ..live(2)
        };
        for now in [-1, MAX_DATE + 1, i64::MAX] {
            assert_eq!(apply(&mut g, item, Register, now), Err(InvalidTime));
        }
        for accepted_at in [-1, MAX_DATE, i64::MAX] {
            assert_eq!(
                apply(
                    &mut g,
                    Live {
                        accepted_at,
                        ..item
                    },
                    Register,
                    MAX_DATE
                ),
                Err(InvalidTime)
            );
        }
        for hold_secs in [-1, MAX_HOLD_SECS + 1, i64::MAX] {
            assert_eq!(
                apply(&mut g, Live { hold_secs, ..item }, Register, 0),
                Err(InvalidHold)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!((g.last_now, g.entries.len()), (0, 1));
        assert_eq!(apply(&mut g, live(2), Register, 0), Ok(Pending));
    }

    #[test]
    fn full_history_refuses_new_keys_until_expiry_without_evicting_live_work() {
        let mut g = guard();
        // Seed directly to avoid a quadratic sequence of admissions.
        assert_eq!(apply(&mut g, live(2), Register, 0), Ok(Pending));
        for key in 1..MAX_EVENTS {
            let mut bytes = [0; 32];
            *bytes.first_chunk_mut().unwrap() = key.to_be_bytes();
            g.record(Pin::new(bytes.into()), 0, 0, Canceled).unwrap();
        }
        let item = live(1);
        assert_eq!(apply(&mut g, item, Register, 0), Err(Capacity));
        assert_eq!(g.entries.len(), MAX_EVENTS);
        assert_eq!(apply(&mut g, live(2), Dispatch, 10), Ok(Final));
        let fresh = Live {
            accepted_at: MAX_WINDOW_SECS,
            ..item
        };
        assert_eq!(apply(&mut g, fresh, Register, MAX_WINDOW_SECS), Ok(Pending));
        assert_eq!(g.entries.len(), 2);
    }

    #[test]
    fn expiry_reclaims_only_old_entries_and_retries_cannot_restart_the_ttl() {
        let mut g = guard();
        let old = Live {
            hold_secs: 0,
            ..live(1)
        };
        let newer = live(2);
        assert_eq!(apply(&mut g, old, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, newer, Register, 0), Ok(Pending));
        assert_eq!(apply(&mut g, old, Dispatch, 0), Ok(Final));
        assert_eq!(
            apply(&mut g, old, Register, MAX_WINDOW_SECS - 1),
            Err(Replay)
        );
        assert_eq!(
            apply(&mut g, old, Register, MAX_WINDOW_SECS),
            Err(InvalidTime)
        );
        assert_eq!(g.entries.len(), 1);
        assert_eq!(
            apply(&mut g, newer, Cancel, MAX_WINDOW_SECS),
            Err(WindowClosed)
        );
        let at = MAX_WINDOW_SECS + 10;
        assert_eq!(apply(&mut g, newer, Dispatch, at), Err(TransitionDenied));
        assert!(g.entries.is_empty());
        assert_eq!(
            apply(
                &mut g,
                Live {
                    accepted_at: at,
                    ..live(3)
                },
                Register,
                at
            ),
            Ok(Pending)
        );
    }
}
