//! Delivery check for scheduled automatic replies. Keep one guard per owner
//! binding across deliveries and restore durable fences before reuse. Resolve
//! the tenant switch, mailbox settings and envelope sender classification live
//! under the delivery lock. Loop suppression and rate reservation still apply.
#![forbid(unsafe_code)]

use crate::oof_engine::{OofState, SenderKind};
pub use crate::oof_external_scope_guard::Binding;
use crate::oof_schedule_window_guard::{self as window, Schedule, Scope};
use crate::recoverable_items::Hold;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};
use zeroize::Zeroizing;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.

/// Trusted tenant policy projected onto the bound mailbox. The ban overrides
/// both the normal audience ceiling and saved contact preferences.
#[derive(Clone, Copy)]
pub struct Policy {
    pub external_ban: bool,
    pub window: window::Policy,
    /// Inclusive UTF-8 byte limit on each original single-line body.
    pub max_body_bytes: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
}

/// Preserve positive protection evidence on partial reads. Missing fields
/// prevent delivery, including an unavailable tenant policy.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub revoked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    pub schedule: Option<Schedule<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    ExternalBanned,
    OutsideAudience,
    InvalidWindow,
    Inactive,
    InvalidBody,
    AllocationFailed,
}

/// Only the selected text crosses into transport. The guard retains no copy.
#[must_use]
pub struct Reply(Zeroizing<String>);

impl Reply {
    pub fn body_for_delivery(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reply([redacted])")
    }
}

struct Session {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    direct: bool,
}

impl Session {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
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

pub struct MailboxOofExternalBanGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl MailboxOofExternalBanGuard {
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

    /// Record matching terminal evidence even without a usable session or
    /// clock. A stronger reason can replace a weaker one, never the reverse.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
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

    /// Use sealed direct-owner principals, nondecreasing UTC Unix seconds and
    /// the directory classification of MAIL FROM. Never infer it from headers.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        sender: SenderKind,
        now: i64,
    ) -> Result<Reply, Denial> {
        self.check(live, sender, now, || Session {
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
        live: &Snapshot<'_>,
        sender: SenderKind,
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<Reply, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        session().require_direct_user(self.binding)?;
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
            || live.revoked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let scope = Scope {
            tenant_id: self.binding.tenant_id,
            mailbox_id: self.binding.mailbox_id.get(),
        };
        if policy.window.scope != scope
            || !(1..=window::MAX_BODY_BYTES).contains(&policy.max_body_bytes)
            || !(1..=window::MAX_HORIZON_SECS).contains(&policy.window.max_duration_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if live
            .schedule
            .is_some_and(|schedule| schedule.scope != scope)
        {
            return Err(Denial::InvalidScope);
        }
        // A valid tenant ban is conclusive even if settings are unavailable.
        // A retry with an older clock must not bypass that decision.
        if policy.external_ban && sender != SenderKind::Internal {
            self.last_now = now;
            return Err(Denial::ExternalBanned);
        }
        let schedule = live.schedule.ok_or(Denial::Unavailable)?;
        if !matches!(schedule.settings.state, OofState::Scheduled { end, .. } if end <= MAX_TIME) {
            return Err(Denial::InvalidWindow);
        }
        for body in [
            schedule.settings.internal_body,
            schedule.settings.external_body,
        ] {
            if body.len() > policy.max_body_bytes || !valid_single_line(body) {
                return Err(Denial::InvalidBody);
            }
        }

        // The shared validator checks duration, horizon, offset and required
        // bodies before intersecting both audiences and selecting one body.
        let body = match window::evaluate(scope, policy.window, schedule, now, sender) {
            Ok(body) => body,
            Err(window::Denial::Inactive) => {
                // A rollback must never reopen an expired valid schedule.
                self.last_now = now;
                return Err(Denial::Inactive);
            }
            Err(window::Denial::OutsideAudience) => {
                self.last_now = now;
                return Err(Denial::OutsideAudience);
            }
            Err(window::Denial::InvalidBody) => return Err(Denial::InvalidBody),
            Err(_) => return Err(Denial::InvalidWindow),
        };
        let mut text = Zeroizing::new(String::new());
        text.try_reserve(body.len())
            .map_err(|_| Denial::AllocationFailed)?;
        text.push_str(body);
        self.last_now = now;
        Ok(Reply(text))
    }
}

// Reuse the MIME control, bidi, filler and variation-selector checks. A reply
// may span several field budgets, but only ASCII space is legal whitespace.
fn valid_single_line(mut body: &str) -> bool {
    if body.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return false;
    }
    while !body.is_empty() {
        let end = body.floor_char_boundary(MAX_FIELD_BYTES);
        let Some((chunk, rest)) = body.split_at_checked(end) else {
            return false;
        };
        if chunk.is_empty() || validate_unfolded_value(chunk).is_err() {
            return false;
        }
        body = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oof_engine::{ExternalAudience, OofSettings};
    use ExternalAudience::{All, Known};
    use SenderKind::{Internal, KnownExternal, UnknownExternal};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 41,
    };
    const POLICY: Policy = Policy {
        external_ban: false,
        window: window::Policy {
            scope: SCOPE,
            max_duration_secs: 60,
            allow_internal: true,
            external_audience: All,
        },
        max_body_bytes: 32,
    };
    const SCHEDULE: Schedule<'static> = Schedule {
        scope: SCOPE,
        utc_offset_minutes: 0,
        settings: OofSettings {
            state: OofState::Scheduled { start: 10, end: 70 },
            external_audience: All,
            internal_body: "Private team update",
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

    fn guard() -> MailboxOofExternalBanGuard {
        MailboxOofExternalBanGuard::new(binding()).unwrap()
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

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            revoked: Some(false),
            state: Some(State::Active),
            policy: Some(POLICY),
            schedule: Some(SCHEDULE),
        }
    }

    #[test]
    fn only_the_direct_owner_in_the_bound_domain_and_generation_is_eligible() {
        for (tenant_id, generation) in [(0, 3), (-1, 3), (7, 0)] {
            let invalid = Binding {
                tenant_id,
                generation: Generation(generation),
                ..binding()
            };
            assert_eq!(
                MailboxOofExternalBanGuard::new(invalid).err(),
                Some(Denial::InvalidScope)
            );
        }
        let other = (ActorId::new(13).unwrap(), Generation(3));
        let stale = (binding().actor_id, Generation(0));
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
                guard.check(&live(), Internal, 20, || bad).unwrap_err(),
                Denial::Forbidden
            );
        }
        assert!(guard.check(&live(), Internal, 10, session).is_ok());
    }

    #[test]
    fn foreign_evidence_cannot_set_or_disclose_any_fence() {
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
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let mut guard = guard();
            let wrong = Snapshot {
                binding: foreign,
                hold: Some(Hold::Discovery),
                ..live()
            };
            assert_eq!(guard.observe(&wrong), Err(Denial::InvalidScope));
            assert!(guard.check(&live(), Internal, 10, session).is_ok());
            let revoked = Snapshot {
                revoked: Some(true),
                ..live()
            };
            assert_eq!(guard.observe(&revoked), Err(Denial::Revoked));
            assert_eq!(guard.observe(&wrong), Err(Denial::InvalidScope));
            assert_eq!(guard.observe(&live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn matching_fences_precede_session_clock_policy_and_transient_state() {
        let mut evidence = Snapshot {
            state: Some(State::Quarantined),
            policy: None,
            schedule: None,
            revoked: Some(true),
            ..live()
        };
        let mut guard = guard();
        for reason in [
            Denial::Revoked,
            Denial::Locked,
            Denial::Immutable,
            Denial::LegalHold,
        ] {
            evidence.locked = Some(reason != Denial::Revoked);
            evidence.immutable = Some(matches!(reason, Denial::Immutable | Denial::LegalHold));
            if reason == Denial::LegalHold {
                evidence.hold = Some(Hold::Litigation);
            }
            let refusal = guard.check(&evidence, KnownExternal, i64::MAX, || unreachable!());
            assert_eq!(refusal.unwrap_err(), reason);
            assert_eq!(guard.observe(&live()), Err(reason));
            assert_eq!(
                guard
                    .check(&live(), Internal, -1, || unreachable!())
                    .unwrap_err(),
                reason
            );
        }
        evidence.hold = Some(Hold::Discovery);
        assert_eq!(self::guard().observe(&evidence), Err(Denial::LegalHold));
    }

    #[test]
    fn partial_evidence_and_quarantine_block_only_while_present() {
        let mut guard = guard();
        for unavailable in [
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                state: Some(State::Quarantined),
                ..live()
            },
            Snapshot {
                state: Some(State::Disabled),
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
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
                schedule: None,
                ..live()
            },
        ] {
            assert_eq!(guard.observe(&unavailable), Ok(()));
            assert_eq!(
                guard
                    .check(&unavailable, Internal, 20, session)
                    .unwrap_err(),
                Denial::Unavailable
            );
        }
        assert!(guard.check(&live(), Internal, 10, session).is_ok());
    }

    #[test]
    fn tenant_ban_precedes_preferences_and_never_redirects_external_to_internal() {
        let mut guard = guard();
        let mut snapshot = Snapshot {
            policy: Some(Policy {
                external_ban: true,
                ..POLICY
            }),
            schedule: None,
            ..live()
        };
        for audience in [ExternalAudience::None, Known, All] {
            let mut schedule = SCHEDULE;
            schedule.settings.external_audience = audience;
            for settings in [None, Some(schedule)] {
                snapshot.schedule = settings;
                for sender in [KnownExternal, UnknownExternal] {
                    assert_eq!(
                        guard.check(&snapshot, sender, 10, session).unwrap_err(),
                        Denial::ExternalBanned
                    );
                }
            }
            let reply = guard.check(&snapshot, Internal, 10, session).unwrap();
            assert_eq!(reply.body_for_delivery(), SCHEDULE.settings.internal_body);
        }
        let reply = guard.check(&live(), UnknownExternal, 10, session).unwrap();
        assert_eq!(reply.body_for_delivery(), SCHEDULE.settings.external_body);
    }

    #[test]
    fn live_suppressions_prevent_rollback_but_allow_a_fresh_policy_change() {
        let mut guard = guard();
        let mut policy = POLICY;
        policy.external_ban = true;
        let banned = Snapshot {
            policy: Some(policy),
            ..live()
        };
        policy.external_ban = false;
        policy.window.external_audience = Known;
        let contacts = Snapshot {
            policy: Some(policy),
            ..live()
        };
        for (snapshot, now, denial) in [
            (banned, 20, Denial::ExternalBanned),
            (contacts, 30, Denial::OutsideAudience),
        ] {
            assert_eq!(
                guard
                    .check(&snapshot, UnknownExternal, now, session)
                    .unwrap_err(),
                denial
            );
            assert_eq!(
                guard
                    .check(&live(), UnknownExternal, now - 1, session)
                    .unwrap_err(),
                Denial::InvalidTime
            );
            assert!(guard.check(&live(), UnknownExternal, now, session).is_ok());
        }
    }

    #[test]
    fn both_audiences_must_admit_the_sender_and_diagnostics_are_content_free() {
        for ceiling in [ExternalAudience::None, Known, All] {
            for preference in [ExternalAudience::None, Known, All] {
                let mut policy = POLICY;
                policy.window.external_audience = ceiling;
                let mut schedule = SCHEDULE;
                schedule.settings.external_audience = preference;
                let snapshot = Snapshot {
                    policy: Some(policy),
                    schedule: Some(schedule),
                    ..live()
                };
                for sender in [Internal, KnownExternal, UnknownExternal] {
                    let result = guard().check(&snapshot, sender, 10, session);
                    let expected = match sender {
                        Internal => SCHEDULE.settings.internal_body,
                        KnownExternal
                            if ![ceiling, preference].contains(&ExternalAudience::None) =>
                        {
                            SCHEDULE.settings.external_body
                        }
                        UnknownExternal if ceiling == All && preference == All => {
                            SCHEDULE.settings.external_body
                        }
                        _ => {
                            assert_eq!(format!("{result:?}"), "Err(OutsideAudience)");
                            continue;
                        }
                    };
                    assert_eq!(format!("{result:?}"), "Ok(Reply([redacted]))");
                    assert_eq!(result.unwrap().body_for_delivery(), expected);
                }
            }
        }
    }

    #[test]
    fn invalid_policy_or_clock_cannot_advance_time() {
        let mut guard = guard();
        assert!(guard.check(&live(), Internal, 10, session).is_ok());
        for now in [i64::MIN, -1, 9, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(&live(), Internal, now, session).unwrap_err(),
                Denial::InvalidTime
            );
        }
        let mut invalid = Snapshot {
            policy: None,
            ..live()
        };
        assert_eq!(
            guard
                .check(&invalid, Internal, MAX_TIME, session)
                .unwrap_err(),
            Denial::InvalidPolicy
        );
        for max_body_bytes in [0, window::MAX_BODY_BYTES + 1, usize::MAX] {
            invalid.policy = Some(Policy {
                max_body_bytes,
                ..POLICY
            });
            assert_eq!(
                guard
                    .check(&invalid, Internal, MAX_TIME, session)
                    .unwrap_err(),
                Denial::InvalidPolicy
            );
        }
        for duration in [-1, 0, window::MAX_HORIZON_SECS + 1, i64::MAX] {
            let mut policy = POLICY;
            policy.window.max_duration_secs = duration;
            invalid.policy = Some(policy);
            assert_eq!(
                guard
                    .check(&invalid, Internal, MAX_TIME, session)
                    .unwrap_err(),
                Denial::InvalidPolicy
            );
        }
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                mailbox_id: 42,
                ..SCOPE
            },
        ] {
            let mut policy = POLICY;
            policy.window.scope = scope;
            invalid.policy = Some(policy);
            assert_eq!(
                guard
                    .check(&invalid, Internal, MAX_TIME, session)
                    .unwrap_err(),
                Denial::InvalidPolicy
            );
            let foreign = Snapshot {
                schedule: Some(Schedule { scope, ..SCHEDULE }),
                ..live()
            };
            assert_eq!(
                guard
                    .check(&foreign, Internal, MAX_TIME, session)
                    .unwrap_err(),
                Denial::InvalidScope
            );
        }
        assert_eq!(guard.last_now, 10);
        assert!(guard.check(&live(), Internal, 10, session).is_ok());
    }

    #[test]
    fn bounded_window_is_half_open_and_cannot_reopen_after_expiry() {
        let mut guard = guard();
        for state in [
            OofState::Disabled,
            OofState::Enabled,
            OofState::Scheduled { start: -1, end: 1 },
            OofState::Scheduled { start: 10, end: 10 },
            OofState::Scheduled { start: 11, end: 10 },
            OofState::Scheduled { start: 10, end: 71 },
            OofState::Scheduled {
                start: 1,
                end: i64::MAX,
            },
            OofState::Scheduled {
                start: window::MAX_HORIZON_SECS,
                end: window::MAX_HORIZON_SECS + 1,
            },
        ] {
            let mut schedule = SCHEDULE;
            schedule.settings.state = state;
            let snapshot = Snapshot {
                schedule: Some(schedule),
                ..live()
            };
            assert_eq!(
                guard.check(&snapshot, Internal, 0, session).unwrap_err(),
                Denial::InvalidWindow
            );
        }
        assert_eq!(
            guard.check(&live(), Internal, 9, session).unwrap_err(),
            Denial::Inactive
        );
        for now in [10, 69] {
            assert!(guard.check(&live(), Internal, now, session).is_ok());
        }
        assert_eq!(
            guard.check(&live(), Internal, 70, session).unwrap_err(),
            Denial::Inactive
        );
        assert_eq!(
            guard.check(&live(), Internal, 69, session).unwrap_err(),
            Denial::InvalidTime
        );
    }

    fn with_body(text: &str, internal: bool) -> Snapshot<'_> {
        let mut schedule = SCHEDULE;
        if internal {
            schedule.settings.internal_body = text;
        } else {
            schedule.settings.external_body = text;
        }
        Snapshot {
            schedule: Some(schedule),
            ..live()
        }
    }

    #[test]
    fn both_bodies_are_checked_before_selection_without_truncation_or_fallback() {
        let exact = "界".repeat(10) + "  ";
        for internal in [false, true] {
            let sender = if internal { Internal } else { KnownExternal };
            let reply = guard()
                .check(&with_body(&exact, internal), sender, 10, session)
                .unwrap();
            assert_eq!(reply.body_for_delivery(), exact);
            for body in ["", "   ", &format!("{exact}x")] {
                for sender in [Internal, KnownExternal] {
                    let result = guard().check(&with_body(body, internal), sender, 10, session);
                    assert_eq!(format!("{result:?}"), "Err(InvalidBody)");
                }
            }
        }
    }

    #[test]
    fn controls_fillers_whitespace_and_variation_selectors_fail_in_either_body() {
        let forbidden = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200f}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ]);
        for c in forbidden {
            let text = format!("a{c}b");
            for internal in [false, true] {
                let result = guard().check(&with_body(&text, internal), Internal, 10, session);
                assert_eq!(result.unwrap_err(), Denial::InvalidBody);
            }
        }
    }

    #[test]
    fn full_body_budget_preserves_utf8_across_validator_boundaries() {
        let mut full = "a".repeat(MAX_FIELD_BYTES - 1);
        full.push('界');
        full.push_str(&"b".repeat(window::MAX_BODY_BYTES - full.len()));
        let policy = Policy {
            max_body_bytes: window::MAX_BODY_BYTES,
            ..POLICY
        };
        let snapshot = Snapshot {
            policy: Some(policy),
            ..with_body(&full, false)
        };
        let reply = guard()
            .check(&snapshot, UnknownExternal, 10, session)
            .unwrap();
        assert_eq!(reply.body_for_delivery(), full);
        let hidden = "x".repeat(MAX_FIELD_BYTES) + "\u{fe0f}";
        let invalid = Snapshot {
            policy: Some(policy),
            ..with_body(&hidden, false)
        };
        assert_eq!(
            guard().check(&invalid, Internal, 10, session).unwrap_err(),
            Denial::InvalidBody
        );
    }
}
