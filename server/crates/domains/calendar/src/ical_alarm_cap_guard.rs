//! All-or-nothing admission of one VEVENT occurrence's decoded VALARMs.
//!
//! Supply every alarm and property, including duplicates, before any lossy
//! projection. Reject malformed components, ambiguous parameters, non-UTC
//! absolute triggers and unsupported duration forms during strict decoding.
//! Resolve relative times in the occurrence's zone to elapsed seconds.
//! Never take calendar scope, limits, the clock or self authorization from ICS.
//! The caller owns recurrence limits and delivery deduplication. Schedule
//! an absolute trigger once for its component, even on a recurring event.
#![forbid(unsafe_code)]

use crate::freebusy_cache_guard::CalendarScope;

pub const MAX_ALARMS_PER_EVENT: usize = 8;
pub const MAX_REPEATS: i64 = 5;
pub const MIN_INTERVAL_SECONDS: i64 = 60;
pub const MAX_INTERVAL_SECONDS: i64 = 86_400;
pub const MAX_OFFSET_SECONDS: i64 = 30 * 86_400;
pub const MAX_HORIZON_SECONDS: i64 = 366 * 86_400;

const MAX_SUMMARY_BYTES: usize = 256;
const MAX_DESCRIPTION_BYTES: usize = 4096;
const MAX_ADDRESS_BYTES: usize = 254;
const MAX_UTC: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

/// Server policy may tighten the hard ceilings. Zero alarms or repeats
/// disables that category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_alarms: usize,
    pub max_repeats: i64,
    pub max_interval_seconds: i64,
    pub max_offset_seconds: i64,
    pub horizon_seconds: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_alarms: MAX_ALARMS_PER_EVENT,
            max_repeats: MAX_REPEATS,
            max_interval_seconds: MAX_INTERVAL_SECONDS,
            max_offset_seconds: MAX_OFFSET_SECONDS,
            horizon_seconds: MAX_HORIZON_SECONDS,
        }
    }
}

impl Limits {
    fn validate(self) -> Result<(), Denial> {
        if self.max_alarms > MAX_ALARMS_PER_EVENT
            || !(0..=MAX_REPEATS).contains(&self.max_repeats)
            || !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&self.max_interval_seconds)
            || !(0..=MAX_OFFSET_SECONDS).contains(&self.max_offset_seconds)
            || !(1..=MAX_HORIZON_SECONDS).contains(&self.horizon_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Event {
    pub calendar: CalendarScope,
    pub start_utc: i64,
    /// Explicit DTEND or end computed from DTSTART and DURATION.
    pub end_utc: Option<i64>,
}

/// Server evidence that the authenticated owner requested this reminder
/// and verified this bare mailbox. Pass None for unsolicited invitations,
/// unverified addresses, or absent consent, even if ATTENDEE names the owner.
#[derive(Clone, Copy)]
pub struct VerifiedSelf<'a> {
    pub calendar: CalendarScope,
    /// Restricted dot-atom local part (ASCII letters, digits, _, + and -).
    pub address: &'a str,
}

#[derive(Clone, Copy)]
pub enum Trigger {
    /// UTC Unix seconds, with no RELATED parameter.
    AbsoluteUtc(i64),
    /// Signed seconds relative to DTSTART (the default).
    FromStart(i64),
    /// Signed seconds relative to an explicitly defined end.
    FromEnd(i64),
}

/// Decoded RFC 5545 properties in any order. Preserve untrimmed values.
/// AUDIO uses only the local default sound. Map ATTACH, extensions and
/// unsupported parameters (including delegated recipients) to Unsupported.
#[derive(Clone, Copy)]
pub enum Property<'a> {
    Action(&'a str),
    Trigger(Trigger),
    Repeat(i64),
    DurationSeconds(i64),
    Summary(&'a str),
    Description(&'a str),
    /// Bare ASCII mailbox decoded from a single mailto URI without headers.
    Attendee(&'a str),
    Unsupported,
}

pub type Alarm<'a> = &'a [Property<'a>];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Display,
    Audio,
    /// Deliver only to the verified owner address, never to a wire value.
    EmailSelf,
}

/// Inclusive UTC Unix seconds. A single firing has no interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Schedule {
    pub action: Action,
    pub first_utc: i64,
    pub last_utc: i64,
    pub interval_seconds: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    TooManyAlarms,
    InvalidProperties,
    UnsupportedAction,
    InvalidText,
    EmailDenied,
    InvalidRepeat,
    OutsideHorizon,
    Capacity,
}

use Denial::*;

fn valid_mailbox(value: &str) -> bool {
    if value.len() > MAX_ADDRESS_BYTES {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
        && setjoin_http_wire::input::domain(domain).is_ok()
        && domain.parse::<std::net::IpAddr>().is_err()
}

fn valid_text(value: &str, max_bytes: usize, multiline: bool) -> bool {
    value.len() <= max_bytes
        && !value.trim().is_empty()
        && !value.chars().any(|c| {
            (c.is_control() && !(multiline && matches!(c, '\t' | '\r' | '\n')))
                || matches!(
                    c,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
}

#[derive(Default)]
struct Fields<'a> {
    action: Option<&'a str>,
    trigger: Option<Trigger>,
    repeat: Option<i64>,
    duration: Option<i64>,
    summary: Option<&'a str>,
    description: Option<&'a str>,
    attendee: Option<&'a str>,
}

impl<'a> Fields<'a> {
    fn decode(properties: Alarm<'a>) -> Result<Self, Denial> {
        use Property::*;
        // All seven supported fields are singletons in this profile.
        if properties.len() > 7 {
            return Err(InvalidProperties);
        }
        let mut f = Self::default();
        for &property in properties {
            match property {
                Action(v) if f.action.is_none() => f.action = Some(v),
                Trigger(v) if f.trigger.is_none() => f.trigger = Some(v),
                Repeat(v) if f.repeat.is_none() => f.repeat = Some(v),
                DurationSeconds(v) if f.duration.is_none() => f.duration = Some(v),
                Summary(v) if f.summary.is_none() => f.summary = Some(v),
                Description(v) if f.description.is_none() => f.description = Some(v),
                Attendee(v) if f.attendee.is_none() => f.attendee = Some(v),
                _ => return Err(InvalidProperties),
            }
        }
        Ok(f)
    }

    fn action(&self, owner: Option<VerifiedSelf<'_>>) -> Result<Action, Denial> {
        let name = self.action.ok_or(InvalidProperties)?;
        if name.len() > "DISPLAY".len() {
            return Err(UnsupportedAction);
        }
        if self
            .summary
            .is_some_and(|s| !valid_text(s, MAX_SUMMARY_BYTES, false))
            || self
                .description
                .is_some_and(|s| !valid_text(s, MAX_DESCRIPTION_BYTES, true))
        {
            return Err(InvalidText);
        }
        if name.eq_ignore_ascii_case("EMAIL") {
            let address = owner.ok_or(EmailDenied)?.address;
            // Exact ASCII case folding includes the local part. Equality to
            // the validated address also excludes URI parameters and lists.
            if !self
                .attendee
                .is_some_and(|a| a.len() <= MAX_ADDRESS_BYTES && a.eq_ignore_ascii_case(address))
                || self.repeat.is_some()
                || self.duration.is_some()
            {
                return Err(EmailDenied);
            }
            if self.summary.is_none() || self.description.is_none() {
                return Err(InvalidProperties);
            }
            return Ok(Action::EmailSelf);
        }
        if self.attendee.is_some() || self.summary.is_some() {
            return Err(InvalidProperties);
        }
        if name.eq_ignore_ascii_case("DISPLAY") {
            self.description.ok_or(InvalidProperties)?;
            Ok(Action::Display)
        } else if name.eq_ignore_ascii_case("AUDIO") {
            if self.description.is_some() {
                return Err(InvalidProperties);
            }
            Ok(Action::Audio)
        } else {
            Err(UnsupportedAction)
        }
    }

    // REPEAT counts additional firings. A positive interval makes the two
    // endpoints sufficient to check every firing without expanding a loop.
    fn repeat_span(&self, limits: Limits) -> Result<i64, Denial> {
        match (self.repeat, self.duration) {
            (None, None) => Ok(0),
            (Some(count), Some(seconds))
                if (1..=limits.max_repeats).contains(&count)
                    && (MIN_INTERVAL_SECONDS..=limits.max_interval_seconds).contains(&seconds) =>
            {
                count.checked_mul(seconds).ok_or(InvalidRepeat)
            }
            _ => Err(InvalidRepeat),
        }
    }
}

impl Trigger {
    fn resolve(self, event: Event) -> Result<(i64, i64), Denial> {
        let (anchor, offset) = match self {
            Self::AbsoluteUtc(at) => return Ok((event.start_utc, at)),
            Self::FromStart(seconds) => (event.start_utc, seconds),
            Self::FromEnd(seconds) => (event.end_utc.ok_or(InvalidTime)?, seconds),
        };
        Ok((anchor, anchor.checked_add(offset).ok_or(InvalidTime)?))
    }
}

/// Return schedules in input order only after the entire event passes.
/// Every firing must lie within the offset cap of its anchor (DTSTART for
/// absolute triggers) and between now and the scheduling horizon, inclusive.
/// Admit at most one non-repeating self email per event.
pub fn admit(
    event: Event,
    alarms: &[Alarm<'_>],
    owner: Option<VerifiedSelf<'_>>,
    limits: Limits,
    now_utc: i64,
) -> Result<Vec<Schedule>, Denial> {
    limits.validate()?;
    let scope = event.calendar;
    if scope.tenant_id <= 0
        || scope.owner_mailbox_id <= 0
        || scope.calendar_id <= 0
        || owner.is_some_and(|o| o.calendar != scope || !valid_mailbox(o.address))
    {
        return Err(InvalidScope);
    }
    if !(0..=MAX_UTC).contains(&now_utc)
        || !(0..=MAX_UTC).contains(&event.start_utc)
        || event
            .end_utc
            .is_some_and(|end| end <= event.start_utc || end > MAX_UTC)
    {
        return Err(InvalidTime);
    }
    if alarms.len() > limits.max_alarms {
        return Err(TooManyAlarms);
    }

    let mut schedules = Vec::new();
    schedules
        .try_reserve_exact(alarms.len())
        .map_err(|_| Capacity)?;
    let mut has_email = false;
    for &alarm in alarms {
        let fields = Fields::decode(alarm)?;
        let action = fields.action(owner)?;
        if action == Action::EmailSelf && has_email {
            return Err(EmailDenied);
        }
        let (anchor, first_utc) = fields.trigger.ok_or(InvalidProperties)?.resolve(event)?;
        let last_utc = first_utc
            .checked_add(fields.repeat_span(limits)?)
            .ok_or(InvalidTime)?;
        if !(0..=MAX_UTC).contains(&first_utc) || last_utc > MAX_UTC {
            return Err(InvalidTime);
        }
        let offset = limits.max_offset_seconds.unsigned_abs();
        if first_utc < now_utc
            || last_utc.checked_sub(now_utc).ok_or(InvalidTime)? > limits.horizon_seconds
            || anchor.abs_diff(first_utc) > offset
            || anchor.abs_diff(last_utc) > offset
        {
            return Err(OutsideHorizon);
        }
        has_email |= action == Action::EmailSelf;
        schedules.push(Schedule {
            action,
            first_utc,
            last_utc,
            interval_seconds: fields.duration,
        });
    }
    Ok(schedules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Property::{
        Action as Act, Attendee, Description, DurationSeconds, Repeat, Summary, Trigger as At,
    };
    use Trigger::{AbsoluteUtc, FromEnd, FromStart};

    const NOW: i64 = 1_800_000_000;
    const START: i64 = NOW + 3600;
    const EVENT: Event = Event {
        calendar: CalendarScope {
            tenant_id: 7,
            owner_mailbox_id: 2,
            calendar_id: 5,
        },
        start_utc: START,
        end_utc: Some(START + 1800),
    };
    const OWNER: VerifiedSelf<'static> = VerifiedSelf {
        calendar: EVENT.calendar,
        address: "Me+Cal@example.test",
    };
    const AUDIO: Alarm<'static> = &[Act("audio"), At(FromStart(0))];
    const EMAIL: Alarm<'static> = &[
        Act("eMail"),
        At(AbsoluteUtc(START)),
        Summary("Private subject"),
        Description("Private body"),
        Attendee("me+cal@EXAMPLE.TEST"),
    ];

    fn check(alarms: &[Alarm<'_>]) -> Result<Vec<Schedule>, Denial> {
        admit(EVENT, alarms, Some(OWNER), Limits::default(), NOW)
    }

    #[test]
    fn accepts_all_three_trigger_forms_and_preserves_order() {
        let display: Alarm<'_> = &[
            Description("提醒\tone\r\ntwo"),
            At(FromStart(-3600)),
            Act("dIsPlAy"),
            DurationSeconds(60),
            Repeat(2),
        ];
        let audio: Alarm<'_> = &[Act("AUDIO"), At(FromEnd(-120))];
        assert_eq!(
            check(&[display, audio, EMAIL]),
            Ok(vec![
                Schedule {
                    action: Action::Display,
                    first_utc: NOW,
                    last_utc: NOW + 120,
                    interval_seconds: Some(60)
                },
                Schedule {
                    action: Action::Audio,
                    first_utc: START + 1680,
                    last_utc: START + 1680,
                    interval_seconds: None
                },
                Schedule {
                    action: Action::EmailSelf,
                    first_utc: START,
                    last_utc: START,
                    interval_seconds: None
                },
            ])
        );
    }

    #[test]
    fn counts_raw_alarms_including_duplicates_before_decoding() {
        assert_eq!(check(&[]), Ok(vec![]));
        assert!(check(&[AUDIO; MAX_ALARMS_PER_EVENT]).is_ok());
        assert_eq!(
            check(&[AUDIO; MAX_ALARMS_PER_EVENT + 1]),
            Err(TooManyAlarms)
        );
        let disabled = Limits {
            max_alarms: 0,
            ..Limits::default()
        };
        assert_eq!(
            admit(EVENT, &[AUDIO], None, disabled, NOW),
            Err(TooManyAlarms)
        );
        assert!(admit(EVENT, &[AUDIO], None, Limits::default(), NOW).is_ok());
    }

    #[test]
    fn validates_scope_and_limits_even_without_alarms() {
        let defaults = Limits::default();
        for limits in [
            Limits {
                max_alarms: MAX_ALARMS_PER_EVENT + 1,
                ..defaults
            },
            Limits {
                max_repeats: -1,
                ..defaults
            },
            Limits {
                max_repeats: MAX_REPEATS + 1,
                ..defaults
            },
            Limits {
                max_interval_seconds: 59,
                ..defaults
            },
            Limits {
                max_interval_seconds: i64::MAX,
                ..defaults
            },
            Limits {
                max_offset_seconds: -1,
                ..defaults
            },
            Limits {
                horizon_seconds: 0,
                ..defaults
            },
            Limits {
                horizon_seconds: MAX_HORIZON_SECONDS + 1,
                ..defaults
            },
        ] {
            assert_eq!(admit(EVENT, &[], None, limits, NOW), Err(InvalidPolicy));
        }
        for calendar in [
            CalendarScope {
                calendar_id: 0,
                ..EVENT.calendar
            },
            CalendarScope {
                tenant_id: -1,
                ..EVENT.calendar
            },
            CalendarScope {
                owner_mailbox_id: 0,
                ..EVENT.calendar
            },
        ] {
            let event = Event { calendar, ..EVENT };
            assert_eq!(admit(event, &[], None, defaults, NOW), Err(InvalidScope));
        }
        let other = VerifiedSelf {
            calendar: CalendarScope {
                owner_mailbox_id: 12,
                ..EVENT.calendar
            },
            ..OWNER
        };
        assert_eq!(
            admit(EVENT, &[EMAIL], Some(other), defaults, NOW),
            Err(InvalidScope)
        );
    }

    #[test]
    fn rejects_negative_or_unrepresentable_utc_and_missing_end() {
        let limits = Limits::default();
        for now in [-1, MAX_UTC + 1, i64::MAX] {
            assert_eq!(admit(EVENT, &[], None, limits, now), Err(InvalidTime));
        }
        for event in [
            Event {
                start_utc: -1,
                ..EVENT
            },
            Event {
                end_utc: Some(START),
                ..EVENT
            },
            Event {
                end_utc: Some(MAX_UTC + 1),
                ..EVENT
            },
        ] {
            assert_eq!(admit(event, &[], None, limits, NOW), Err(InvalidTime));
        }
        for trigger in [
            AbsoluteUtc(-1),
            AbsoluteUtc(MAX_UTC + 1),
            FromStart(i64::MIN),
            FromEnd(i64::MAX),
        ] {
            assert_eq!(check(&[&[Act("AUDIO"), At(trigger)]]), Err(InvalidTime));
        }
        let final_event = Event {
            start_utc: MAX_UTC,
            end_utc: None,
            ..EVENT
        };
        assert!(admit(final_event, &[AUDIO], None, limits, MAX_UTC).is_ok());
        for alarm in [
            &[Act("AUDIO"), At(FromEnd(0))] as Alarm<'_>,
            &[
                Act("AUDIO"),
                At(FromStart(0)),
                Repeat(1),
                DurationSeconds(60),
            ],
        ] {
            assert_eq!(
                admit(final_event, &[alarm], None, limits, MAX_UTC),
                Err(InvalidTime)
            );
        }
    }

    #[test]
    fn enforces_both_horizons_on_first_and_final_firings() {
        let limits = Limits {
            max_offset_seconds: 120,
            horizon_seconds: 3720,
            ..Limits::default()
        };
        let test = |trigger, limits| {
            let alarm: Alarm<'_> = &[Act("AUDIO"), At(trigger), Repeat(1), DurationSeconds(60)];
            admit(EVENT, &[alarm], None, limits, NOW)
        };
        assert!(test(FromStart(-120), limits).is_ok());
        assert!(test(AbsoluteUtc(START + 60), limits).is_ok());
        assert_eq!(test(AbsoluteUtc(START - 121), limits), Err(OutsideHorizon));
        assert_eq!(
            test(
                FromStart(61),
                Limits {
                    horizon_seconds: 5000,
                    ..limits
                }
            ),
            Err(OutsideHorizon)
        );
        assert_eq!(
            test(
                FromStart(61),
                Limits {
                    max_offset_seconds: 500,
                    ..limits
                }
            ),
            Err(OutsideHorizon)
        );
        assert_eq!(
            test(AbsoluteUtc(NOW - 1), Limits::default()),
            Err(OutsideHorizon)
        );
        assert_eq!(
            test(FromStart(MAX_OFFSET_SECONDS + 1), Limits::default()),
            Err(OutsideHorizon)
        );
    }

    #[test]
    fn repeat_requires_a_bounded_positive_duration_and_count_together() {
        let test = |count, interval| {
            check(&[&[
                Act("AUDIO"),
                At(FromStart(0)),
                Repeat(count),
                DurationSeconds(interval),
            ]])
        };
        assert!(test(MAX_REPEATS, MAX_INTERVAL_SECONDS).is_ok());
        for count in [-1, 0, MAX_REPEATS + 1, i64::MAX] {
            assert_eq!(test(count, 60), Err(InvalidRepeat));
        }
        for interval in [i64::MIN, -1, 0, 59, MAX_INTERVAL_SECONDS + 1, i64::MAX] {
            assert_eq!(test(2, interval), Err(InvalidRepeat));
        }
        for unpaired in [Repeat(1), DurationSeconds(60)] {
            assert_eq!(
                check(&[&[Act("AUDIO"), At(FromStart(0)), unpaired]]),
                Err(InvalidRepeat)
            );
        }
    }

    #[test]
    fn applies_stricter_repeat_policy_and_checks_final_addition() {
        let alarm: Alarm<'_> = &[
            Act("AUDIO"),
            At(FromStart(0)),
            Repeat(2),
            DurationSeconds(90),
        ];
        let defaults = Limits::default();
        for limits in [
            Limits {
                max_repeats: 1,
                ..defaults
            },
            Limits {
                max_interval_seconds: 89,
                ..defaults
            },
        ] {
            assert_eq!(
                admit(EVENT, &[alarm], None, limits, NOW),
                Err(InvalidRepeat)
            );
        }
        let overflow: Alarm<'_> = &[
            Act("AUDIO"),
            At(AbsoluteUtc(i64::MAX)),
            Repeat(1),
            DurationSeconds(60),
        ];
        assert_eq!(check(&[AUDIO, overflow]), Err(InvalidTime));
    }

    #[test]
    fn rejects_ambiguous_fields_unknown_actions_and_attachments() {
        for action in [
            "",
            "PROCEDURE",
            "X-PUSH",
            " DISPLAY",
            "AUDIO\r\n",
            "AUD\u{202e}IO",
        ] {
            assert_eq!(
                check(&[AUDIO, &[Act(action), At(FromStart(0))]]),
                Err(UnsupportedAction)
            );
        }
        for extra in [
            Act("EMAIL"),
            At(FromEnd(1)),
            Attendee(OWNER.address),
            Summary("subject"),
            Description("body"),
            Property::Unsupported,
        ] {
            assert_eq!(
                check(&[&[Act("AUDIO"), At(FromStart(0)), extra]]),
                Err(InvalidProperties)
            );
        }
        for alarm in [
            &[] as Alarm<'_>,
            &[Act("AUDIO")],
            &[At(FromStart(0))],
            &[Act("DISPLAY"), At(FromStart(0))],
            &[
                Act("DISPLAY"),
                At(FromStart(0)),
                Description("ok"),
                Attendee(OWNER.address),
            ],
            &[
                Act("EMAIL"),
                At(FromStart(0)),
                Attendee(OWNER.address),
                Description("body"),
            ],
        ] {
            assert_eq!(check(&[alarm]), Err(InvalidProperties));
        }
    }

    #[test]
    fn only_one_verified_self_delivery_and_no_email_repeats() {
        assert_eq!(
            admit(EVENT, &[EMAIL], None, Limits::default(), NOW),
            Err(EmailDenied)
        );
        assert_eq!(check(&[EMAIL, EMAIL]), Err(EmailDenied));
        let mut repeated = EMAIL.to_vec();
        repeated.extend([Repeat(1), DurationSeconds(60)]);
        assert_eq!(check(&[&repeated]), Err(EmailDenied));
        for address in [OWNER.address, "other@example.test", "user@elsewhere.test"] {
            let mut multiple = EMAIL.to_vec();
            multiple.push(Attendee(address));
            assert_eq!(check(&[&multiple]), Err(InvalidProperties));
        }
        let mut missing = EMAIL.to_vec();
        missing.pop();
        assert_eq!(check(&[&missing]), Err(EmailDenied));
    }

    #[test]
    fn recipient_mismatch_and_header_injection_give_only_redacted_errors() {
        for address in [
            "other@example.test",
            "me+cal@elsewhere.test",
            "me@example.test",
            "me+cal@example.test?bcc=x@example.test",
            "me+cal@example.test\r\nBcc:x@example.test",
            "me+cal@example.test,other@example.test",
            "me+cal@\u{2066}example.test",
        ] {
            let alarm: Alarm<'_> = &[
                Act("EMAIL"),
                At(FromStart(0)),
                Summary("Private subject"),
                Description("Private body"),
                Attendee(address),
            ];
            assert_eq!(format!("{:?}", check(&[AUDIO, alarm])), "Err(EmailDenied)");
        }
        for address in [
            "",
            "bad..name@example.test",
            "me@-example.test",
            "me@\texample.test",
            "a@b.test?cc=c",
        ] {
            let owner = VerifiedSelf { address, ..OWNER };
            assert_eq!(
                admit(EVENT, &[], Some(owner), Limits::default(), NOW),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn only_body_permits_line_breaks_and_tabs_and_text_is_byte_bounded() {
        let test = |summary: &str, description: &str| {
            check(&[&[
                Act("EMAIL"),
                At(FromStart(0)),
                Attendee(OWNER.address),
                Summary(summary),
                Description(description),
            ]])
        };
        assert!(test("ok", "one\r\ntwo\tthree").is_ok());
        for text in ["a\tb", "a\rb", "a\nb"] {
            assert_eq!(test(text, "body"), Err(InvalidText));
        }
        for text in [
            " ",
            "a\0",
            "a\u{85}",
            "a\u{061c}",
            "a\u{200f}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{202e}",
            "a\u{2069}",
        ] {
            assert_eq!(test(text, "body"), Err(InvalidText));
            assert_eq!(test("subject", text), Err(InvalidText));
        }
        let subject = "x".repeat(MAX_SUMMARY_BYTES);
        let body = "é".repeat(MAX_DESCRIPTION_BYTES / 2);
        assert!(test(&subject, &body).is_ok());
        assert_eq!(test(&format!("{subject}x"), &body), Err(InvalidText));
        assert_eq!(test(&subject, &format!("{body}x")), Err(InvalidText));
    }
}
