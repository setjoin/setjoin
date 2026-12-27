//! Preflight personal automatic-reply changes. Keep one guard per trusted
//! owner binding across retries and restore durable fences before reuse.
//! Recheck under the write lock. Delivery still requires live sender
//! classification and loop suppression. No reply text is retained here.
#![forbid(unsafe_code)]

use crate::oof_engine::{ExternalAudience, OofState};
use crate::oof_schedule_window_guard::{self as window, Schedule, Scope};
use crate::recoverable_items::Hold;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    /// The authenticated generation shared by the user and mailbox principals.
    pub generation: Generation,
}

impl Binding {
    fn scope(self) -> Scope {
        Scope {
            tenant_id: self.tenant_id,
            mailbox_id: self.mailbox_id.get(),
        }
    }
}

/// Tenant policy resolved independently for the target mailbox. The byte
/// limit applies to each original UTF-8 reply, before trimming or escaping.
#[derive(Clone, Copy)]
pub struct Policy {
    pub window: window::Policy,
    pub max_body_bytes: usize,
}

/// Report positive evidence even on partial reads. Unknown protection,
/// revocation or policy prevents a write without permanently fencing it.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub locked: Option<bool>,
    pub revoked: Option<bool>,
    pub active: bool,
    pub policy: Option<Policy>,
}

/// Clear removes all replies. A scheduled configuration always has an
/// internal reply and may also enable contacts or all external senders.
/// Bodies are single-line text. An inactive external draft never grants access.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    Clear,
    Schedule(Schedule<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InternalBlocked,
    ExternalBlocked,
    InvalidWindow,
    DurationExceeded,
    InvalidBody,
}

struct Session {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    direct: bool,
}

impl Session {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.owner != self.user
            || self.mailbox != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct OofExternalScopeGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl OofExternalScopeGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Observe trusted evidence without a clock or principals. A stronger
    /// fence can supersede an earlier reason. Clearance cannot reset it.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.locked == Some(true), Denial::Locked),
            (live.revoked == Some(true), Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals from the same owner session and UTC
    /// Unix seconds. Only an admitted configuration advances the clock.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Session {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            owner: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        request: Request<'_>,
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        session().require_direct_user(self.binding)?;
        if !live.active
            || live.hold != Some(Hold::None)
            || live.locked != Some(false)
            || live.revoked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let scope = self.binding.scope();
        if policy.window.scope != scope
            || !(1..=window::MAX_BODY_BYTES).contains(&policy.max_body_bytes)
            || !(1..=window::MAX_HORIZON_SECS).contains(&policy.window.max_duration_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let Request::Schedule(schedule) = request {
            policy.check_schedule(scope, schedule, now)?;
        }
        self.last_now = now;
        Ok(())
    }
}

impl Policy {
    fn check_schedule(self, scope: Scope, schedule: Schedule<'_>, now: i64) -> Result<(), Denial> {
        use ExternalAudience::{All, Known, None};
        if schedule.scope != scope {
            return Err(Denial::InvalidScope);
        }
        if !self.window.allow_internal {
            return Err(Denial::InternalBlocked);
        }
        let settings = schedule.settings;
        // Reject widening at configuration time, even though delivery also
        // intersects the saved audience with the current tenant policy.
        match (settings.external_audience, self.window.external_audience) {
            (None, _) | (Known, Known | All) | (All, All) => {}
            _ => return Err(Denial::ExternalBlocked),
        }
        // Allow edits during an active interval, never after its exclusive end.
        if !matches!(settings.state, OofState::Scheduled { end, .. } if now < end && end <= MAX_TIME)
        {
            return Err(Denial::InvalidWindow);
        }
        for body in [settings.internal_body, settings.external_body] {
            if body.len() > self.max_body_bytes || body.chars().any(forbidden) {
                return Err(Denial::InvalidBody);
            }
        }
        // The shared validator checks start < end, checked duration, UTC
        // offset, lookahead and required nonblank bodies.
        window::validate(scope, self.window, schedule, now).map_err(|error| match error {
            window::Denial::DurationExceeded => Denial::DurationExceeded,
            window::Denial::InvalidBody => Denial::InvalidBody,
            _ => Denial::InvalidWindow,
        })
    }
}

// Configuration accepts single-line text. Reject formatting controls,
// fillers, tags and variation selectors even at the edges of a reply.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oof_engine::OofSettings;
    use ExternalAudience::{All, Known};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 41,
    };
    const POLICY: Policy = Policy {
        window: window::Policy {
            scope: SCOPE,
            max_duration_secs: 60,
            allow_internal: true,
            external_audience: Known,
        },
        max_body_bytes: 32,
    };
    const SCHEDULE: Schedule<'static> = Schedule {
        scope: SCOPE,
        utc_offset_minutes: 0,
        settings: OofSettings {
            state: OofState::Scheduled { start: 10, end: 70 },
            external_audience: Known,
            internal_body: "Team update",
            external_body: "Away",
        },
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: SCOPE.tenant_id,
            mailbox_id: MailboxId::new(SCOPE.mailbox_id).unwrap(),
            actor_id: ActorId::new(12).unwrap(),
            generation: Generation(3),
        }
    }

    fn session() -> Session {
        let b = binding();
        Session {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            owner: (b.actor_id, b.generation),
            mailbox: b.mailbox_id,
            direct: true,
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            locked: Some(false),
            revoked: Some(false),
            active: true,
            policy: Some(POLICY),
        }
    }

    fn guard() -> OofExternalScopeGuard {
        OofExternalScopeGuard::new(binding()).unwrap()
    }

    #[test]
    fn requires_same_direct_owner_domain_and_nonzero_generation() {
        for (tenant_id, generation) in [(0, 3), (-1, 3), (7, 0)] {
            let bad = Binding {
                tenant_id,
                generation: Generation(generation),
                ..binding()
            };
            assert_eq!(
                OofExternalScopeGuard::new(bad).err(),
                Some(Denial::InvalidScope)
            );
        }
        let other = (ActorId::new(13).unwrap(), Generation(3));
        let stale = (binding().actor_id, Generation(2));
        let mut guard = guard();
        for bad in [
            Session {
                domain: None,
                ..session()
            },
            Session {
                domain: Some(8),
                ..session()
            },
            Session {
                direct: false,
                ..session()
            },
            Session {
                user: other,
                owner: other,
                ..session()
            },
            Session {
                user: stale,
                owner: stale,
                ..session()
            },
            Session {
                owner: other,
                ..session()
            },
            Session {
                owner: stale,
                ..session()
            },
            Session {
                mailbox: MailboxId::new(42).unwrap(),
                ..session()
            },
        ] {
            assert_eq!(
                guard.check(&live(), Request::Clear, 20, || bad),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.check(&live(), Request::Clear, 0, session), Ok(()));
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_reveals_a_fence() {
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(42).unwrap(),
                ..binding()
            },
            Binding {
                actor_id: ActorId::new(13).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let mut guard = guard();
            let bad = Snapshot {
                binding: foreign,
                locked: Some(true),
                ..live()
            };
            assert_eq!(guard.observe(&bad), Err(Denial::InvalidScope));
            assert_eq!(guard.check(&live(), Request::Clear, 0, session), Ok(()));
            let revoked = Snapshot {
                revoked: Some(true),
                ..live()
            };
            assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(guard.observe(&bad), Err(Denial::InvalidScope));
            assert_eq!(guard.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn matching_fences_precede_clock_authentication_and_partial_reads() {
        for (hold, locked, revoked, reason) in [
            (
                Some(Hold::Litigation),
                Some(true),
                Some(true),
                Denial::LegalHold,
            ),
            (Some(Hold::Discovery), None, None, Denial::LegalHold),
            (None, Some(true), Some(true), Denial::Locked),
            (None, None, Some(true), Denial::Revoked),
        ] {
            let mut guard = guard();
            let evidence = Snapshot {
                hold,
                locked,
                revoked,
                active: false,
                policy: None,
                ..live()
            };
            let unexpected = || unreachable!("terminal evidence must precede authorization");
            assert_eq!(
                guard.check(&evidence, Request::Clear, -1, unexpected),
                Err(reason)
            );
            assert_eq!(
                guard.check(&live(), Request::Clear, i64::MAX, unexpected),
                Err(reason)
            );
            assert_eq!(
                guard.check(&live(), Request::Schedule(SCHEDULE), 1, session),
                Err(reason)
            );
        }
    }

    #[test]
    fn unknown_or_inactive_is_transient_but_protection_only_strengthens() {
        let mut guard = guard();
        for incomplete in [
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                revoked: None,
                ..live()
            },
            Snapshot {
                active: false,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&incomplete, Request::Clear, 2, session),
                Err(Denial::Unavailable)
            );
        }
        assert_eq!(guard.check(&live(), Request::Clear, 1, session), Ok(()));
        let mut evidence = live();
        evidence.revoked = Some(true);
        assert_eq!(guard.observe(&evidence), Err(Denial::Revoked));
        evidence.locked = Some(true);
        assert_eq!(guard.observe(&evidence), Err(Denial::Locked));
        evidence.hold = Some(Hold::Discovery);
        assert_eq!(guard.observe(&evidence), Err(Denial::LegalHold));
        assert_eq!(guard.observe(&live()), Err(Denial::LegalHold));
    }

    #[test]
    fn audience_must_be_a_subset_at_write_time() {
        use ExternalAudience::None as Off;
        let blocked = Err(Denial::ExternalBlocked);
        for (limit, requested, expected) in [
            (Off, Off, Ok(())),
            (Off, Known, blocked),
            (Off, All, blocked),
            (Known, Off, Ok(())),
            (Known, Known, Ok(())),
            (Known, All, blocked),
            (All, Off, Ok(())),
            (All, Known, Ok(())),
            (All, All, Ok(())),
        ] {
            let mut policy = POLICY;
            policy.window.external_audience = limit;
            let mut schedule = SCHEDULE;
            schedule.settings.external_audience = requested;
            let mut guard = guard();
            let mut snapshot = live();
            snapshot.policy = Some(policy);
            let request = Request::Schedule(schedule);
            assert_eq!(guard.check(&snapshot, request, 1, session), expected);
            policy.window.allow_internal = false;
            snapshot.policy = Some(policy);
            assert_eq!(
                guard.check(&snapshot, request, 2, session),
                Err(Denial::InternalBlocked)
            );
            assert_eq!(guard.check(&snapshot, Request::Clear, 2, session), Ok(()));
        }
    }

    #[test]
    fn policy_limits_are_never_clamped_or_allowed_to_advance_time() {
        let mut guard = guard();
        let invalid = |policy| Snapshot { policy, ..live() };
        let mut foreign = POLICY;
        foreign.window.scope.tenant_id = 8;
        let mut check = |policy| {
            assert_eq!(
                guard.check(&invalid(policy), Request::Clear, 1000, session),
                Err(Denial::InvalidPolicy)
            );
        };
        check(None);
        check(Some(foreign));
        for max_body_bytes in [0, window::MAX_BODY_BYTES + 1, usize::MAX] {
            check(Some(Policy {
                max_body_bytes,
                ..POLICY
            }));
        }
        for duration in [-1, 0, window::MAX_HORIZON_SECS + 1, i64::MAX] {
            let mut policy = POLICY;
            policy.window.max_duration_secs = duration;
            check(Some(policy));
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.check(&live(), Request::Clear, now, session),
                Err(Denial::InvalidTime)
            );
        }
        let request = Request::Schedule(SCHEDULE);
        assert_eq!(guard.check(&live(), request, 10, session), Ok(()));
        assert_eq!(guard.check(&live(), request, 10, session), Ok(()));
        assert_eq!(
            guard.check(&live(), request, 9, session),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn scheduled_intervals_are_bounded_nonempty_and_unexpired() {
        let mut guard = guard();
        let mut check = |state, now| {
            let mut schedule = SCHEDULE;
            schedule.settings.state = state;
            guard.check(&live(), Request::Schedule(schedule), now, session)
        };
        for state in [OofState::Disabled, OofState::Enabled] {
            assert_eq!(check(state, 0), Err(Denial::InvalidWindow));
        }
        for (start, end) in [
            (i64::MIN, i64::MAX),
            (-1, 1),
            (2, 2),
            (2, 1),
            (window::MAX_HORIZON_SECS, window::MAX_HORIZON_SECS + 1),
        ] {
            assert_eq!(
                check(OofState::Scheduled { start, end }, 0),
                Err(Denial::InvalidWindow)
            );
        }
        assert_eq!(
            check(OofState::Scheduled { start: 0, end: 61 }, 0),
            Err(Denial::DurationExceeded)
        );
        let state = SCHEDULE.settings.state;
        assert_eq!(check(state, 70), Err(Denial::InvalidWindow));
        assert_eq!(check(state, 0), Ok(()));
        assert_eq!(check(state, 69), Ok(()));
        let start = MAX_TIME - 1;
        assert_eq!(
            check(
                OofState::Scheduled {
                    start,
                    end: MAX_TIME + 1
                },
                start
            ),
            Err(Denial::InvalidWindow)
        );
        assert_eq!(
            check(
                OofState::Scheduled {
                    start,
                    end: MAX_TIME
                },
                start
            ),
            Ok(())
        );
    }

    #[test]
    fn both_replies_are_bounded_by_bytes_and_never_echoed() {
        let mut schedule = SCHEDULE;
        schedule.scope.mailbox_id = 42;
        assert_eq!(
            POLICY.check_schedule(SCOPE, schedule, 0),
            Err(Denial::InvalidScope)
        );
        let full = "é".repeat(POLICY.max_body_bytes / 2);
        let oversized = format!("{full}a");
        for internal in [true, false] {
            let check = |body: &str, audience| {
                let mut schedule = SCHEDULE;
                schedule.settings.external_audience = audience;
                if internal {
                    schedule.settings.internal_body = body;
                } else {
                    schedule.settings.external_body = body;
                }
                POLICY.check_schedule(SCOPE, schedule, 0)
            };
            assert_eq!(check(&full, Known), Ok(()));
            for body in ["", "   ", &oversized] {
                assert_eq!(check(body, Known), Err(Denial::InvalidBody));
            }
            let hidden = "\u{a0}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{180e}\u{200b}\u{200f}\
                          \u{2028}\u{202e}\u{2066}\u{2069}\u{3000}\u{3164}\u{feff}\u{ffa0}\u{e0061}";
            for c in hidden
                .chars()
                .chain('\0'..='\u{1f}')
                .chain('\u{7f}'..='\u{9f}')
                .chain('\u{fe00}'..='\u{fe0f}')
                .chain('\u{e0100}'..='\u{e01ef}')
            {
                let body = format!("private{c}reply@example.test");
                let result = check(&body, ExternalAudience::None);
                assert_eq!(result, Err(Denial::InvalidBody));
                assert_eq!(format!("{result:?}"), "Err(InvalidBody)");
            }
        }
    }
}
