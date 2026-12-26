//! ActiveSync Settings OOF admission for one authenticated enrollment. Serialize
//! with policy changes, wipes and the actual read or write. Restore terminal
//! fences before reuse. The host owns provisioning, HTML sanitization and
//! committing the exact admitted replacement before acknowledging Set.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::eas_oof_and_settings::{
    BodyType, Duration, ExternalAudience, GetResponse, Message, OofState, Reply, Set,
    MAX_REPLY_BYTES,
};
use setjoin_http_wire::eas_sync::RemoteWipe;
use setjoin_http_wire::input::time::rfc3339;

pub const MAX_HORIZON_SECONDS: i64 = 366 * 86_400;
const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// Effective tenant ceilings. The horizon bounds both elapsed duration and
/// how far ahead the end can be. Byte limits apply to drafts too.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_horizon_seconds: i64,
    pub max_internal_bytes: usize,
    pub max_external_bytes: usize,
    pub max_external_audience: ExternalAudience,
}

/// Fresh server evidence for the authenticated owner. Resolve both grants
/// independently for this mailbox. No request field establishes identity.
#[derive(Clone, Copy)]
pub struct Access {
    pub actor: ActorId,
    pub device: Device,
    pub can_get: bool,
    pub can_set: bool,
    pub policy: Policy,
}

/// Fixed audit reasons only. Keep wire values and identities out of logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidWindow,
    InvalidReply,
    ExternalDenied,
    SettingsUnavailable,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_admitted: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_admitted: 0,
        })
    }

    // Only matching evidence may reveal or latch a terminal stop. A wipe
    // outranks revocation even if the device later appears allowed again.
    fn authorize(&mut self, access: Access, permitted: bool, now: i64) -> Result<i64, Denial> {
        let Access { device, policy, .. } = access;
        if device.binding != self.binding
            || access.actor != self.binding.enrollment.owner
            || policy.tenant_id != self.binding.tenant_id
        {
            return Err(Denial::BindingMismatch);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        let stop = if wipe || self.closed == Some(Denial::WipeFenced) {
            Some(Denial::WipeFenced)
        } else if device.state == Some(State::Revoked) {
            Some(Denial::Revoked)
        } else {
            self.closed
        };
        if let Some(reason) = stop {
            self.closed = Some(reason);
            return Err(reason);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if !permitted {
            return Err(Denial::Forbidden);
        }
        if now < self.last_admitted {
            return Err(Denial::InvalidClock);
        }
        if !(1..=MAX_HORIZON_SECONDS).contains(&policy.max_horizon_seconds)
            || !(1..=MAX_REPLY_BYTES).contains(&policy.max_internal_bytes)
            || policy.max_external_bytes > MAX_REPLY_BYTES
            || (policy.max_external_bytes == 0
                && policy.max_external_audience != ExternalAudience::None)
        {
            return Err(Denial::InvalidPolicy);
        }
        now.checked_add(policy.max_horizon_seconds)
            .ok_or(Denial::InvalidClock)
    }

    /// Resolve only after authorization, scoped to the supplied binding.
    /// Missing and foreign results are indistinguishable. Use nondecreasing
    /// UTC Unix seconds for both operations.
    pub fn get<'a>(
        &mut self,
        access: Access,
        now: i64,
        kind: BodyType,
        resolve: impl FnOnce(Binding) -> Option<(Binding, GetResponse<'a>)>,
    ) -> Result<GetResponse<'a>, Denial> {
        let horizon = self.authorize(access, access.can_get, now)?;
        let (_, response) = resolve(self.binding)
            .filter(|(binding, _)| *binding == self.binding)
            .ok_or(Denial::SettingsUnavailable)?;
        let settings = match (kind, &response) {
            (BodyType::Text, GetResponse::Text(s))
            | (BodyType::Html, GetResponse::SanitizedHtml(s)) => s,
            _ => return Err(Denial::InvalidReply),
        };
        let policy = access.policy;
        policy.check_window(settings.state, settings.duration, horizon, None)?;
        policy.check_audience(settings.external_audience)?;
        for (reply, limit, required) in [
            (
                settings.internal_reply,
                policy.max_internal_bytes,
                settings.state != OofState::Disabled,
            ),
            (
                settings.external_reply,
                policy.max_external_bytes,
                settings.external_audience != ExternalAudience::None,
            ),
        ] {
            if let Some(language) = reply.and_then(|r| r.language) {
                if language.len() > 64
                    || !language.split('-').all(|part| {
                        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())
                    })
                {
                    return Err(Denial::InvalidReply);
                }
            }
            check_body(reply.map(|r| r.message), limit, required)?;
        }
        self.last_admitted = now;
        Ok(response)
    }

    /// Admit a complete replacement. Never merge omitted slots with old
    /// settings or substitute an internal reply for a missing external one.
    /// Untrusted HTML must be converted to plain text before admission.
    pub fn set(
        &mut self,
        access: Access,
        now: i64,
        set: Set<'_>,
    ) -> Result<ExternalAudience, Denial> {
        let horizon = self.authorize(access, access.can_set, now)?;
        let policy = access.policy;
        policy.check_window(set.state, set.duration, horizon, Some(now))?;
        if set.state != OofState::Disabled && !set.internal.is_some_and(|m| m.enabled) {
            return Err(Denial::InvalidReply);
        }
        check_message(set.internal, policy.max_internal_bytes)?;
        check_message(set.external_known, policy.max_external_bytes)?;
        check_message(set.external_unknown, policy.max_external_bytes)?;
        // Bound the bodies before the wire helper compares external slots.
        let audience = set
            .external_audience()
            .map_err(|_| Denial::ExternalDenied)?;
        policy.check_audience(audience)?;
        self.last_admitted = now;
        Ok(audience)
    }
}

fn nanos(seconds: i64) -> Result<i128, Denial> {
    i128::from(seconds)
        .checked_mul(NANOS_PER_SECOND)
        .ok_or(Denial::InvalidClock)
}

fn utc(value: &str) -> Result<i128, Denial> {
    if !(20..=30).contains(&value.len()) || !value.ends_with('Z') {
        return Err(Denial::InvalidWindow);
    }
    rfc3339(value)
        .map(|t| t.as_nanosecond())
        .filter(|&t| t >= 0)
        .ok_or(Denial::InvalidWindow)
}

impl Policy {
    fn check_window(
        self,
        state: OofState,
        duration: Option<Duration<'_>>,
        horizon: i64,
        set_at: Option<i64>,
    ) -> Result<(), Denial> {
        let Some(duration) = duration else {
            return if state == OofState::Scheduled {
                Err(Denial::InvalidWindow)
            } else {
                Ok(())
            };
        };
        let start = utc(duration.start)?;
        let end = utc(duration.end)?;
        let span = end.checked_sub(start).ok_or(Denial::InvalidWindow)?;
        if span <= 0 || span > nanos(self.max_horizon_seconds)? || end > nanos(horizon)? {
            return Err(Denial::InvalidWindow);
        }
        // An expired schedule may still be read, but cannot be scheduled anew.
        if let (OofState::Scheduled, Some(now)) = (state, set_at) {
            if end <= nanos(now)? {
                return Err(Denial::InvalidWindow);
            }
        }
        Ok(())
    }

    fn check_audience(self, audience: ExternalAudience) -> Result<(), Denial> {
        use ExternalAudience::{All, Known, None};
        match (self.max_external_audience, audience) {
            (_, None) | (Known, Known) | (All, _) => Ok(()),
            _ => Err(Denial::ExternalDenied),
        }
    }
}

fn check_message(message: Option<Message<'_>>, limit: usize) -> Result<(), Denial> {
    let Some(message) = message else {
        return Ok(());
    };
    let body = match message.reply {
        Some(Reply::Text(text)) => Some(text),
        Some(Reply::HtmlNeedsSanitization(_)) => return Err(Denial::InvalidReply),
        None => None,
    };
    check_body(body, limit, message.enabled)
}

fn check_body(body: Option<&str>, limit: usize, required: bool) -> Result<(), Denial> {
    let text = body.unwrap_or_default();
    if text.len() > limit
        || (required && text.trim().is_empty())
        || text.chars().any(forbidden_char)
    {
        return Err(Denial::InvalidReply);
    }
    Ok(())
}

// is_control covers Cc only. Also exclude format controls, invisible fillers,
// variation selectors, Unicode line/paragraph separators and WBXML noncharacters.
fn forbidden_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::ews_oof_settings::{OofSettings, Reply as StoredReply};

    const STAFF: &str = "Away\tuntil\r\nMonday";
    const STORED: OofSettings<'static> = OofSettings {
        state: OofState::Enabled,
        duration: None,
        external_audience: ExternalAudience::Known,
        internal_reply: Some(StoredReply {
            language: Some("en-US"),
            message: STAFF,
        }),
        external_reply: Some(StoredReply {
            language: None,
            message: "Out\n\t\r",
        }),
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (Guard, Access) {
        let binding = binding(1, 2, 3, 4);
        let access = Access {
            actor: binding.enrollment.owner,
            device: Device {
                binding,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            can_get: true,
            can_set: true,
            policy: Policy {
                tenant_id: 1,
                max_horizon_seconds: 60,
                max_internal_bytes: STAFF.len(),
                max_external_bytes: 6,
                max_external_audience: ExternalAudience::Known,
            },
        };
        (Guard::new(binding).unwrap(), access)
    }

    fn message(text: &str) -> Message<'_> {
        Message {
            enabled: true,
            reply: Some(Reply::Text(text)),
        }
    }

    fn replacement<'a>() -> Set<'a> {
        Set {
            state: OofState::Enabled,
            duration: None,
            internal: Some(message(STAFF)),
            external_known: Some(message("Out\n\t\r")),
            external_unknown: None,
        }
    }

    fn denied_before_read(guard: &mut Guard, access: Access, now: i64, reason: Denial) {
        let result = guard.get(access, now, BodyType::Text, |_| panic!("unexpected lookup"));
        assert_eq!(result.err(), Some(reason));
    }

    #[test]
    fn exact_binding_and_grants_precede_lookup_and_foreign_wipes_never_latch() {
        let (mut guard, access) = fixture();
        assert!(Guard::new(binding(0, 2, 3, 4)).is_err());
        for other in [
            binding(9, 2, 3, 4),
            binding(1, 9, 3, 4),
            binding(1, 2, 9, 4),
            binding(1, 2, 3, 9),
        ] {
            let mut foreign = access;
            foreign.device.binding = other;
            foreign.device.remote_wipe = RemoteWipe::Pending;
            denied_before_read(&mut guard, foreign, 1, Denial::BindingMismatch);
            assert_eq!(
                guard.set(foreign, 1, replacement()),
                Err(Denial::BindingMismatch)
            );
            let result = guard.get(access, 1, BodyType::Text, |_| {
                Some((other, GetResponse::Text(STORED)))
            });
            assert_eq!(result.err(), Some(Denial::SettingsUnavailable));
        }
        let mut foreign = access;
        foreign.actor = ActorId::new(9).unwrap();
        denied_before_read(&mut guard, foreign, 1, Denial::BindingMismatch);
        let mut foreign = access;
        foreign.policy.tenant_id = 9;
        denied_before_read(&mut guard, foreign, 1, Denial::BindingMismatch);
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let mut blocked = access;
            blocked.device.state = state;
            denied_before_read(&mut guard, blocked, 1, Denial::DeviceNotAllowed);
        }
        let write = Access {
            can_get: false,
            ..access
        };
        let read = Access {
            can_set: false,
            ..access
        };
        denied_before_read(&mut guard, write, 1, Denial::Forbidden);
        assert_eq!(guard.set(read, 1, replacement()), Err(Denial::Forbidden));
        assert_eq!(
            guard.set(write, 1, replacement()),
            Ok(ExternalAudience::Known)
        );
        let result = guard.get(read, 1, BodyType::Text, |bound| {
            assert!(bound == access.device.binding);
            Some((bound, GetResponse::Text(STORED)))
        });
        assert!(matches!(result, Ok(GetResponse::Text(s)) if s == STORED));
    }

    #[test]
    fn every_terminal_phase_blocks_both_operations_and_wipe_outranks_revocation() {
        for (state, remote) in [
            (State::WipeRequested(None), RemoteWipe::None),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
            ),
            (State::WipeExecuted(WipeLevel::Device), RemoteWipe::None),
            (State::Allowed, RemoteWipe::Pending),
            (State::Revoked, RemoteWipe::Acked),
            (State::Allowed, RemoteWipe::Wiped),
        ] {
            let (mut guard, access) = fixture();
            let mut stopped = access;
            stopped.device.state = Some(State::Revoked);
            stopped.can_get = false;
            stopped.policy.max_internal_bytes = 0;
            denied_before_read(&mut guard, stopped, 1, Denial::Revoked);
            assert_eq!(guard.set(access, 1, replacement()), Err(Denial::Revoked));
            stopped.device.state = Some(state);
            stopped.device.remote_wipe = remote;
            assert_eq!(
                guard.set(stopped, 1, replacement()),
                Err(Denial::WipeFenced)
            );
            denied_before_read(&mut guard, access, 1, Denial::WipeFenced);
            assert_eq!(guard.set(access, 1, replacement()), Err(Denial::WipeFenced));
        }
    }

    #[test]
    fn invalid_clocks_and_policy_never_reach_storage_or_advance_admission() {
        let (mut guard, access) = fixture();
        for now in [-1, i64::MAX] {
            denied_before_read(&mut guard, access, now, Denial::InvalidClock);
            let (mut wiped_guard, mut wiped) = fixture();
            wiped.device.remote_wipe = RemoteWipe::Pending;
            denied_before_read(&mut wiped_guard, wiped, now, Denial::WipeFenced);
        }
        let policy = access.policy;
        for bad in [
            Policy {
                max_horizon_seconds: 0,
                ..policy
            },
            Policy {
                max_horizon_seconds: MAX_HORIZON_SECONDS + 1,
                ..policy
            },
            Policy {
                max_internal_bytes: MAX_REPLY_BYTES + 1,
                ..policy
            },
            Policy {
                max_external_bytes: usize::MAX,
                ..policy
            },
            Policy {
                max_external_bytes: 0,
                ..policy
            },
        ] {
            denied_before_read(
                &mut guard,
                Access {
                    policy: bad,
                    ..access
                },
                5,
                Denial::InvalidPolicy,
            );
        }
        assert!(guard.set(access, 2, replacement()).is_ok());
        denied_before_read(&mut guard, access, 1, Denial::InvalidClock);
    }

    #[test]
    fn terminal_evidence_survives_invalid_clocks_and_overflowing_horizons() {
        for (now, horizon) in [(-1, 60), (1, i64::MAX), (i64::MAX, 60)] {
            for (state, remote, reason) in [
                (State::Allowed, RemoteWipe::Pending, Denial::WipeFenced),
                (
                    State::WipeRequested(None),
                    RemoteWipe::None,
                    Denial::WipeFenced,
                ),
                (State::Revoked, RemoteWipe::None, Denial::Revoked),
            ] {
                let (mut guard, allowed) = fixture();
                let mut stopped = allowed;
                stopped.device.state = Some(state);
                stopped.device.remote_wipe = remote;
                stopped.policy.max_horizon_seconds = horizon;
                denied_before_read(&mut guard, stopped, now, reason);
                denied_before_read(&mut guard, allowed, 2, reason);
                assert_eq!(guard.set(allowed, 3, replacement()), Err(reason));
            }
        }
    }

    #[test]
    fn scheduled_windows_are_half_open_and_keep_nanosecond_precision() {
        let (mut guard, access) = fixture();
        let mut set = Set {
            state: OofState::Scheduled,
            ..replacement()
        };
        assert_eq!(guard.set(access, 1, set), Err(Denial::InvalidWindow));
        let epoch = "1970-01-01T00:00:00Z";
        let start = "1970-01-01T00:00:01Z";
        let end = "1970-01-01T00:01:01Z";
        for (from, to) in [
            ("1969-12-31T23:59:59.999999999Z", "1970-01-01T00:00:02Z"),
            ("1970-02-30T00:00:00Z", end),
            ("1970-01-01T00:00:01+00:00", end),
            (end, start),
            (start, "1970-01-01T00:00:01.000Z"),
            (epoch, start),
            (epoch, end),
            ("1970-01-01T00:01:00Z", "1970-01-01T00:01:01.000000001Z"),
        ] {
            set.duration = Some(Duration {
                start: from,
                end: to,
            });
            assert_eq!(guard.set(access, 1, set), Err(Denial::InvalidWindow));
        }
        set.duration = Some(Duration { start, end });
        assert!(guard.set(access, 1, set).is_ok());
        assert!(guard.set(access, 60, set).is_ok());
        assert_eq!(guard.set(access, 61, set), Err(Denial::InvalidWindow));
        let stored = OofSettings {
            state: set.state,
            duration: set.duration,
            ..STORED
        };
        let result = guard.get(access, 61, BodyType::Text, |b| {
            Some((b, GetResponse::Text(stored)))
        });
        assert!(matches!(result, Ok(GetResponse::Text(s)) if s == stored));
        assert_eq!(guard.set(access, 60, set), Err(Denial::InvalidClock));
        set.state = OofState::Disabled;
        set.duration = Some(Duration {
            start: end,
            end: start,
        });
        assert_eq!(guard.set(access, 61, set), Err(Denial::InvalidWindow));
    }

    #[test]
    fn zero_external_budget_allows_clearing_but_never_storing_a_draft() {
        let (mut guard, mut access) = fixture();
        access.policy.max_external_audience = ExternalAudience::None;
        access.policy.max_external_bytes = 0;
        let mut set = Set {
            state: OofState::Disabled,
            duration: None,
            internal: None,
            external_known: None,
            external_unknown: None,
        };
        assert_eq!(guard.set(access, 0, set), Ok(ExternalAudience::None));
        set.external_known = Some(Message {
            enabled: false,
            ..message("x")
        });
        assert_eq!(guard.set(access, 0, set), Err(Denial::InvalidReply));
    }

    #[test]
    fn external_slots_never_widen_or_override_policy() {
        let (mut guard, mut access) = fixture();
        let mut set = replacement();
        access.policy.max_external_audience = ExternalAudience::None;
        assert_eq!(guard.set(access, 0, set), Err(Denial::ExternalDenied));
        set.external_known = None;
        assert_eq!(guard.set(access, 0, set), Ok(ExternalAudience::None));
        set.external_unknown = Some(message("Public"));
        access.policy.max_external_audience = ExternalAudience::All;
        assert_eq!(guard.set(access, 0, set), Err(Denial::ExternalDenied));
        set.external_known = Some(message("Other"));
        assert_eq!(guard.set(access, 0, set), Err(Denial::ExternalDenied));
        set.external_known = set.external_unknown;
        assert_eq!(guard.set(access, 0, set), Ok(ExternalAudience::All));
        access.policy.max_external_audience = ExternalAudience::Known;
        set.state = OofState::Disabled;
        assert_eq!(guard.set(access, 0, set), Err(Denial::ExternalDenied));
    }

    #[test]
    fn invalid_text_in_any_slot_including_drafts_is_rejected_without_echo() {
        let (mut guard, access) = fixture();
        for c in [
            '\0',
            '\u{b}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let text = format!("x{c}");
            let bad = Some(message(&text));
            let draft = Some(Message {
                enabled: false,
                ..message(&text)
            });
            for set in [
                Set {
                    internal: bad,
                    ..replacement()
                },
                Set {
                    external_known: bad,
                    ..replacement()
                },
                Set {
                    external_unknown: draft,
                    ..replacement()
                },
            ] {
                assert_eq!(guard.set(access, 5, set), Err(Denial::InvalidReply));
            }
        }
        for reply in [
            None,
            Some(Reply::Text(" \t")),
            Some(Reply::HtmlNeedsSanitization("x")),
            Some(Reply::Text("界界x")),
        ] {
            let set = Set {
                external_known: Some(Message {
                    enabled: true,
                    reply,
                }),
                ..replacement()
            };
            assert_eq!(guard.set(access, 5, set), Err(Denial::InvalidReply));
        }
        let set = Set {
            internal: Some(message("private text beyond limit")),
            ..replacement()
        };
        assert_eq!(
            format!("{:?}", guard.set(access, 5, set)),
            "Err(InvalidReply)"
        );
        assert!(guard.set(access, 0, replacement()).is_ok());
    }

    #[test]
    fn get_revalidates_stored_bodies_audience_window_and_representation() {
        let (mut guard, access) = fixture();
        let missing = guard.get(access, 1, BodyType::Text, |_| None);
        assert_eq!(missing.err(), Some(Denial::SettingsUnavailable));
        let mut get = |s| {
            guard
                .get(access, 1, BodyType::Text, |b| {
                    Some((b, GetResponse::Text(s)))
                })
                .err()
        };
        let bad = Some(StoredReply {
            language: None,
            message: "x\u{200b}",
        });
        assert_eq!(
            get(OofSettings {
                internal_reply: Some(StoredReply {
                    language: Some("en\tUS"),
                    message: STAFF,
                }),
                ..STORED
            }),
            Some(Denial::InvalidReply)
        );
        assert_eq!(
            get(OofSettings {
                internal_reply: bad,
                ..STORED
            }),
            Some(Denial::InvalidReply)
        );
        assert_eq!(
            get(OofSettings {
                external_reply: bad,
                ..STORED
            }),
            Some(Denial::InvalidReply)
        );
        assert_eq!(
            get(OofSettings {
                external_audience: ExternalAudience::All,
                ..STORED
            }),
            Some(Denial::ExternalDenied)
        );
        assert_eq!(
            get(OofSettings {
                state: OofState::Scheduled,
                ..STORED
            }),
            Some(Denial::InvalidWindow)
        );
        let result = guard.get(access, 1, BodyType::Html, |b| {
            Some((b, GetResponse::Text(STORED)))
        });
        assert_eq!(result.err(), Some(Denial::InvalidReply));
    }
}
