//! Stateless preflight for scheduled Exchange automatic replies. Supply the
//! authorized mailbox, its live policy and the independently scoped settings.
//! Recheck at delivery with the directory classification of the envelope
//! sender, before reserving a sender in the OOF reply loop guard.
#![forbid(unsafe_code)]

use crate::oof_engine::{ExternalAudience, OofSettings, OofState, SenderKind};

pub const MAX_HORIZON_SECS: i64 = 366 * 86_400;
pub const MAX_OFFSET_MINUTES: i16 = 14 * 60;
pub const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    /// Inclusive, from one second through MAX_HORIZON_SECS.
    pub max_duration_secs: i64,
    pub allow_internal: bool,
    /// Upper bound on the mailbox's external audience. Known means contacts.
    pub external_audience: ExternalAudience,
}

#[derive(Clone, Copy)]
pub struct Schedule<'a> {
    pub scope: Scope,
    /// Minutes east of UTC. The endpoints are already UTC Unix seconds.
    pub utc_offset_minutes: i16,
    pub settings: OofSettings<'a>,
}

/// Fieldless so a refusal cannot disclose scope, timestamps or reply text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidTime,
    InvalidOffset,
    InvalidWindow,
    DurationExceeded,
    BeyondHorizon,
    InvalidBody,
    Inactive,
    OutsideAudience,
}

/// Check the complete settings before considering activity or sender access.
/// A future window may be configured if its end fits the scheduling horizon.
pub fn validate(
    target: Scope,
    policy: Policy,
    schedule: Schedule<'_>,
    now: i64,
) -> Result<(), Denial> {
    if target.tenant_id <= 0
        || target.mailbox_id <= 0
        || target != policy.scope
        || target != schedule.scope
    {
        return Err(Denial::InvalidScope);
    }
    if !(1..=MAX_HORIZON_SECS).contains(&policy.max_duration_secs) {
        return Err(Denial::InvalidPolicy);
    }
    if now < 0 {
        return Err(Denial::InvalidTime);
    }
    let horizon = now
        .checked_add(MAX_HORIZON_SECS)
        .ok_or(Denial::InvalidTime)?;
    if !(-MAX_OFFSET_MINUTES..=MAX_OFFSET_MINUTES).contains(&schedule.utc_offset_minutes) {
        return Err(Denial::InvalidOffset);
    }

    let settings = schedule.settings;
    let OofState::Scheduled { start, end } = settings.state else {
        return Err(Denial::InvalidWindow);
    };
    if start < 0 || end <= start {
        return Err(Denial::InvalidWindow);
    }
    if end.checked_sub(start).ok_or(Denial::InvalidWindow)? > policy.max_duration_secs {
        return Err(Denial::DurationExceeded);
    }
    if end > horizon {
        return Err(Denial::BeyondHorizon);
    }
    if !valid_body(settings.internal_body)
        || !valid_body(settings.external_body)
        || settings.internal_body.trim().is_empty()
        || (settings.external_audience != ExternalAudience::None
            && settings.external_body.trim().is_empty())
    {
        return Err(Denial::InvalidBody);
    }
    Ok(())
}

fn valid_body(body: &str) -> bool {
    body.len() <= MAX_BODY_BYTES
        && !body.contains(|c: char| {
            (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

/// Select only the permitted body during `[start, end)`. Both the live policy
/// and mailbox settings must admit an external sender. No internal fallback.
pub fn evaluate(
    target: Scope,
    policy: Policy,
    schedule: Schedule<'_>,
    now: i64,
    sender: SenderKind,
) -> Result<&str, Denial> {
    validate(target, policy, schedule, now)?;
    let settings = schedule.settings;
    if !settings.state.is_active(now) {
        return Err(Denial::Inactive);
    }
    use ExternalAudience::{All, Known};
    match (sender, policy.external_audience, settings.external_audience) {
        (SenderKind::Internal, _, _) if policy.allow_internal => Ok(settings.internal_body),
        (SenderKind::KnownExternal, Known | All, Known | All)
        | (SenderKind::UnknownExternal, All, All) => Ok(settings.external_body),
        _ => Err(Denial::OutsideAudience),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExternalAudience::{All, Known, None};
    use SenderKind::{Internal, KnownExternal, UnknownExternal};

    const TARGET: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 12,
    };
    const POLICY: Policy = Policy {
        scope: TARGET,
        max_duration_secs: 60,
        allow_internal: true,
        external_audience: All,
    };
    const SCHEDULE: Schedule<'static> = Schedule {
        scope: TARGET,
        utc_offset_minutes: 0,
        settings: OofSettings {
            state: OofState::Scheduled {
                start: 100,
                end: 160,
            },
            external_audience: Known,
            internal_body: "Team\tupdate\r\nBack soon",
            external_body: "Away\n\t谢谢\r",
        },
    };

    fn window(start: i64, end: i64) -> Schedule<'static> {
        let mut schedule = SCHEDULE;
        schedule.settings.state = OofState::Scheduled { start, end };
        schedule
    }

    #[test]
    fn requires_positive_matching_target_policy_and_settings() {
        for scope in [
            Scope {
                tenant_id: 8,
                ..TARGET
            },
            Scope {
                mailbox_id: 13,
                ..TARGET
            },
        ] {
            let policy = Policy { scope, ..POLICY };
            let schedule = Schedule { scope, ..SCHEDULE };
            for (target, live, stored) in [
                (scope, POLICY, SCHEDULE),
                (TARGET, policy, SCHEDULE),
                (TARGET, POLICY, schedule),
            ] {
                assert_eq!(
                    evaluate(target, live, stored, 100, Internal),
                    Err(Denial::InvalidScope)
                );
            }
        }
        for id in [0, -1, i64::MIN] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..TARGET
                },
                Scope {
                    mailbox_id: id,
                    ..TARGET
                },
            ] {
                let policy = Policy { scope, ..POLICY };
                let schedule = Schedule { scope, ..SCHEDULE };
                assert_eq!(
                    validate(scope, policy, schedule, 100),
                    Err(Denial::InvalidScope)
                );
            }
        }
    }

    #[test]
    fn rejects_unbounded_states_and_invalid_utc_intervals() {
        for state in [OofState::Disabled, OofState::Enabled] {
            let mut schedule = SCHEDULE;
            schedule.settings.state = state;
            assert_eq!(
                validate(TARGET, POLICY, schedule, 0),
                Err(Denial::InvalidWindow)
            );
        }
        for (start, end) in [
            (-1, 1),
            (-2, -1),
            (0, -1),
            (1, 1),
            (2, 1),
            (i64::MIN, i64::MAX),
        ] {
            assert_eq!(
                validate(TARGET, POLICY, window(start, end), 0),
                Err(Denial::InvalidWindow)
            );
        }
        for now in [i64::MIN, -1, i64::MAX - MAX_HORIZON_SECS + 1, i64::MAX] {
            assert_eq!(
                evaluate(TARGET, POLICY, SCHEDULE, now, Internal),
                Err(Denial::InvalidTime)
            );
        }
        assert!(evaluate(TARGET, POLICY, window(0, 1), 0, Internal).is_ok());
    }

    #[test]
    fn duration_and_lookahead_are_independent_inclusive_limits() {
        for max_duration_secs in [-1, 0, MAX_HORIZON_SECS + 1, i64::MAX] {
            let policy = Policy {
                max_duration_secs,
                ..POLICY
            };
            assert_eq!(
                evaluate(TARGET, policy, SCHEDULE, 0, UnknownExternal),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            validate(TARGET, POLICY, window(100, 161), 160),
            Err(Denial::DurationExceeded)
        );
        let end = 100 + MAX_HORIZON_SECS;
        assert_eq!(validate(TARGET, POLICY, window(end - 1, end), 100), Ok(()));
        assert_eq!(
            validate(TARGET, POLICY, window(end, end + 1), 100),
            Err(Denial::BeyondHorizon)
        );
        let policy = Policy {
            max_duration_secs: MAX_HORIZON_SECS,
            ..POLICY
        };
        assert_eq!(validate(TARGET, policy, window(100, end), 100), Ok(()));
    }

    #[test]
    fn offsets_never_shift_the_half_open_utc_window() {
        for utc_offset_minutes in [-840, -210, 0, 345, 840] {
            let schedule = Schedule {
                utc_offset_minutes,
                ..SCHEDULE
            };
            let reply = |now| evaluate(TARGET, POLICY, schedule, now, Internal);
            assert_eq!(reply(99), Err(Denial::Inactive));
            assert_eq!(reply(100), Ok(SCHEDULE.settings.internal_body));
            assert_eq!(reply(159), Ok(SCHEDULE.settings.internal_body));
            assert_eq!(reply(160), Err(Denial::Inactive));
        }
        for utc_offset_minutes in [i16::MIN, -841, 841, i16::MAX] {
            let schedule = Schedule {
                utc_offset_minutes,
                ..SCHEDULE
            };
            assert_eq!(
                validate(TARGET, POLICY, schedule, 0),
                Err(Denial::InvalidOffset)
            );
        }
    }

    #[test]
    fn external_permissions_intersect_and_never_grant_internal_replies() {
        let denied = Err(Denial::OutsideAudience);
        let external = Ok(SCHEDULE.settings.external_body);
        for (limit, audience, contact, stranger) in [
            (None, None, denied, denied),
            (None, Known, denied, denied),
            (None, All, denied, denied),
            (Known, None, denied, denied),
            (Known, Known, external, denied),
            (Known, All, external, denied),
            (All, None, denied, denied),
            (All, Known, external, denied),
            (All, All, external, external),
        ] {
            let mut schedule = SCHEDULE;
            schedule.settings.external_audience = audience;
            for allow_internal in [false, true] {
                let policy = Policy {
                    allow_internal,
                    external_audience: limit,
                    ..POLICY
                };
                let reply = |sender| evaluate(TARGET, policy, schedule, 100, sender);
                assert_eq!(reply(KnownExternal), contact);
                assert_eq!(reply(UnknownExternal), stranger);
                assert_eq!(
                    reply(Internal),
                    if allow_internal {
                        Ok(SCHEDULE.settings.internal_body)
                    } else {
                        denied
                    }
                );
            }
        }
    }

    #[test]
    fn validates_both_bodies_even_when_inactive_or_external_replies_are_off() {
        let mut schedule = SCHEDULE;
        schedule.settings.external_audience = None;
        schedule.settings.external_body = "";
        assert!(evaluate(TARGET, POLICY, schedule, 100, Internal).is_ok());
        for c in [
            '\0',
            '\u{0b}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let text = format!("private{c}reply");
            let mut invalid = schedule;
            invalid.settings.external_body = &text;
            let result = evaluate(TARGET, POLICY, invalid, 0, Internal);
            assert_eq!(result, Err(Denial::InvalidBody));
            assert_eq!(format!("{result:?}"), "Err(InvalidBody)");
            let mut invalid = SCHEDULE;
            invalid.settings.internal_body = &text;
            assert_eq!(
                evaluate(TARGET, POLICY, invalid, 100, KnownExternal),
                Err(Denial::InvalidBody)
            );
        }
    }

    #[test]
    fn required_bodies_are_nonblank_and_bounded_by_utf8_bytes() {
        let full = "é".repeat(MAX_BODY_BYTES / 2);
        let mut schedule = SCHEDULE;
        schedule.settings.internal_body = &full;
        schedule.settings.external_body = &full;
        assert_eq!(validate(TARGET, POLICY, schedule, 100), Ok(()));
        let oversized = format!("{full}x");
        for body in ["", " \t\r\n", &oversized] {
            let mut invalid = SCHEDULE;
            invalid.settings.internal_body = body;
            assert_eq!(
                validate(TARGET, POLICY, invalid, 100),
                Err(Denial::InvalidBody)
            );
            let mut invalid = SCHEDULE;
            invalid.settings.external_body = body;
            assert_eq!(
                evaluate(TARGET, POLICY, invalid, 100, KnownExternal),
                Err(Denial::InvalidBody)
            );
        }
    }
}
