//! A18 Stage B (#984). Prepare one visual and spoken alert at the send boundary.
//! Share the A18 receipt guard across devices. Serialize the fresh access and
//! preference reads, this check and publication with revocation. Never queue a
//! prepared payload for retry or log the input. Recheck on every reconnect.
#![forbid(unsafe_code)]

use crate::notification_a11y::{Access, Attempt, Binding, Boundary, Denial, Guard, Item, Plan};
use jiff::{civil::Time, tz::TimeZone, Timestamp};
use serde::Serialize;
use std::num::NonZeroU64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Channel {
    Push,
    InApp,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Privacy {
    Hidden,
    InAppOnly,
    PrivateSurface,
}

/// Daily UTC interval [start, end). Equal endpoints silence the full day.
#[derive(Clone, Copy)]
pub struct QuietHours {
    pub start_utc: Time,
    pub end_utc: Time,
}

impl QuietHours {
    fn contains(self, utc: Time) -> bool {
        if self.start_utc < self.end_utc {
            (self.start_utc..self.end_utc).contains(&utc)
        } else {
            utc >= self.start_utc || utc < self.end_utc
        }
    }
}

/// Complete, independently scoped device preferences. An empty allowlist
/// disables all channels. An empty quiet-hours list disables scheduled muting.
pub struct Preferences<'a> {
    pub binding: Binding,
    pub terminal: NonZeroU64,
    pub enabled_channels: &'a [Channel],
    pub quiet_hours: &'a [QuietHours],
    pub do_not_disturb: bool,
    pub privacy: Privacy,
}

impl Preferences<'_> {
    fn permits(&self, channel: Channel, now: Timestamp) -> bool {
        let utc = TimeZone::UTC.to_datetime(now).time();
        !self.do_not_disturb
            && self.enabled_channels.contains(&channel)
            && !self.quiet_hours.iter().any(|window| window.contains(utc))
    }

    fn permits_preview(&self, channel: Channel) -> bool {
        match self.privacy {
            Privacy::Hidden => false,
            Privacy::InAppOnly => channel == Channel::InApp,
            Privacy::PrivateSurface => true,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Category {
    Mail,
    Meeting,
}

/// Resolve the content from the scoped item in the attempt. The input itself
/// deliberately has no wire or debug representation.
pub struct Notification<'a> {
    pub attempt: Attempt,
    pub channel: Channel,
    pub severity: Severity,
    pub subject: &'a str,
    pub body: &'a str,
    pub sender: &'a str,
}

#[derive(Serialize)]
struct Preview<'a> {
    subject: &'a str,
    body: &'a str,
    sender: &'a str,
}

/// The complete wire allowlist. Localize generic announcements from the two
/// closed enums. A redacted alert retains no preview or routing identifiers.
#[derive(Serialize)]
pub struct Payload<'a> {
    category: Category,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<Preview<'a>>,
}

/// Supply live owner access for this exact attempt and the server clock.
/// Neither suppression nor failure authorizes a fallback alert. Suppression
/// advances the check sequence without spending the cross-device receipt.
pub fn prepare<'a>(
    guard: &mut Guard,
    notification: Notification<'a>,
    access: Access,
    preferences: Option<&Preferences<'_>>,
    now: Timestamp,
) -> Result<Option<Payload<'a>>, Denial> {
    let Notification {
        attempt,
        channel,
        severity,
        subject,
        body,
        sender,
    } = notification;
    if attempt.boundary == Boundary::Click {
        return Err(Denial::Scope);
    }

    let access = match access {
        Access::Fresh {
            checked,
            mut surface,
        } => {
            if checked != attempt {
                return Err(Denial::Scope);
            }
            match preferences {
                Some(p) if p.binding != attempt.binding || p.terminal != attempt.terminal => {
                    return Err(Denial::Scope);
                }
                Some(p) if p.permits(channel, now) => {
                    surface.allow_preview &= p.permits_preview(channel);
                    Access::Fresh { checked, surface }
                }
                _ => Access::Unknown,
            }
        }
        other => other,
    };
    let preview = match guard.plan(attempt, access)? {
        Plan::Preview => Some(Preview {
            subject,
            body,
            sender,
        }),
        Plan::Generic => None,
        Plan::Suppress | Plan::BlockClick | Plan::Open => return Ok(None),
    };
    let category = match attempt.item {
        Item::Mail(_) => Category::Mail,
        Item::Meeting(_) => Category::Meeting,
    };
    Ok(Some(Payload {
        category,
        severity,
        preview,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification_a11y::Surface;
    use jiff::civil::time;
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MeetingId, MessageId};

    const PRIVATE: Surface = Surface {
        locked: Some(false),
        sharing: Some(false),
        do_not_disturb: Some(false),
        allow_preview: true,
    };

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    fn attempt(sequence: u64) -> Attempt {
        Attempt {
            binding: Binding {
                tenant_id: 1,
                user_id: ActorId::new(2).unwrap(),
                account_id: MailboxId::new(3).unwrap(),
                generation: Generation(4),
            },
            terminal: id(5),
            event: id(6),
            item: Item::Mail(MessageId::new(7).unwrap()),
            boundary: Boundary::Receive,
            sequence: id(sequence),
        }
    }

    fn preferences(a: Attempt) -> Preferences<'static> {
        Preferences {
            binding: a.binding,
            terminal: a.terminal,
            enabled_channels: &[Channel::Push, Channel::InApp],
            quiet_hours: &[],
            do_not_disturb: false,
            privacy: Privacy::PrivateSurface,
        }
    }

    fn alert(attempt: Attempt) -> Notification<'static> {
        Notification {
            attempt,
            channel: Channel::Push,
            severity: Severity::Critical,
            subject: "Confidential subject",
            body: "Private body",
            sender: "sender@example.invalid",
        }
    }

    fn fresh(checked: Attempt) -> Access {
        Access::Fresh {
            checked,
            surface: PRIVATE,
        }
    }

    fn wire(
        guard: &mut Guard,
        notification: Notification<'_>,
        access: Access,
        prefs: Option<&Preferences<'_>>,
        seconds: i64,
    ) -> Result<Option<Value>, Denial> {
        let now = Timestamp::from_second(seconds).unwrap();
        prepare(guard, notification, access, prefs, now)
            .map(|payload| payload.map(|p| serde_json::to_value(p).unwrap()))
    }

    #[test]
    fn daily_utc_windows_include_start_exclude_end_and_wrap_midnight() {
        let windows = [
            QuietHours {
                start_utc: time(12, 0, 0, 0),
                end_utc: time(13, 0, 0, 0),
            },
            QuietHours {
                start_utc: time(22, 0, 0, 0),
                end_utc: time(6, 0, 0, 0),
            },
        ];
        let a = attempt(1);
        let prefs = Preferences {
            quiet_hours: &windows,
            ..preferences(a)
        };
        for (second, allowed) in [
            (0, false),
            (6 * 3600 - 1, false),
            (6 * 3600, true),
            (12 * 3600 - 1, true),
            (12 * 3600, false),
            (13 * 3600, true),
            (22 * 3600 - 1, true),
            (22 * 3600, false),
            (24 * 3600 - 1, false),
            (36 * 3600, false),
        ] {
            let mut guard = Guard::new(a.binding).unwrap();
            let result = wire(&mut guard, alert(a), fresh(a), Some(&prefs), second).unwrap();
            assert_eq!(result.is_some(), allowed, "second {second}");
        }
        let all_day = QuietHours {
            start_utc: time(12, 0, 0, 0),
            end_utc: time(12, 0, 0, 0),
        };
        assert!(all_day.contains(time(0, 0, 0, 0)));
        assert!(all_day.contains(all_day.start_utc));
        assert!(all_day.contains(time(23, 59, 59, 0)));
    }

    #[test]
    fn muting_one_device_preserves_delivery_on_another() {
        let a = attempt(1);
        let b = Attempt {
            terminal: id(8),
            ..attempt(2)
        };
        let mut guard = Guard::new(a.binding).unwrap();
        let muted = Preferences {
            do_not_disturb: true,
            ..preferences(a)
        };
        assert_eq!(
            wire(&mut guard, alert(a), fresh(a), Some(&muted), 0),
            Ok(None)
        );
        let send = |guard: &mut Guard, a| wire(guard, alert(a), fresh(a), Some(&preferences(a)), 0);
        assert_eq!(send(&mut guard, a), Err(Denial::ReusedCheck));
        assert!(send(&mut guard, b).unwrap().is_some());
        let retry = Attempt {
            boundary: Boundary::Reconnect,
            ..attempt(3)
        };
        assert_eq!(send(&mut guard, retry), Ok(None));
    }

    #[test]
    fn opt_out_missing_preferences_and_uncertain_dnd_suppress_even_critical_push() {
        let a = attempt(1);
        let prefs = Preferences {
            enabled_channels: &[Channel::InApp],
            ..preferences(a)
        };
        let mut guard = Guard::new(a.binding).unwrap();
        assert_eq!(
            wire(&mut guard, alert(a), fresh(a), Some(&prefs), 0),
            Ok(None)
        );
        let b = attempt(2);
        let in_app = Notification {
            channel: Channel::InApp,
            ..alert(b)
        };
        assert!(wire(&mut guard, in_app, fresh(b), Some(&prefs), 0)
            .unwrap()
            .is_some());
        let mut guard = Guard::new(a.binding).unwrap();
        assert_eq!(wire(&mut guard, alert(a), fresh(a), None, 0), Ok(None));
        for (a, do_not_disturb) in [(attempt(2), Some(true)), (attempt(3), None)] {
            let access = Access::Fresh {
                checked: a,
                surface: Surface {
                    do_not_disturb,
                    ..PRIVATE
                },
            };
            assert_eq!(
                wire(&mut guard, alert(a), access, Some(&preferences(a)), 0),
                Ok(None)
            );
        }
    }

    #[test]
    fn redacted_json_contains_only_category_and_severity() {
        let a = attempt(1);
        let render = |privacy, surface, channel| {
            let mut guard = Guard::new(a.binding).unwrap();
            let access = Access::Fresh {
                checked: a,
                surface,
            };
            let prefs = Preferences {
                privacy,
                ..preferences(a)
            };
            let notification = Notification {
                channel,
                ..alert(a)
            };
            wire(&mut guard, notification, access, Some(&prefs), 0)
                .unwrap()
                .unwrap()
        };
        let generic = json!({"category": "mail", "severity": "critical"});
        for surface in [
            Surface {
                locked: Some(true),
                ..PRIVATE
            },
            Surface {
                locked: None,
                ..PRIVATE
            },
            Surface {
                sharing: Some(true),
                ..PRIVATE
            },
            Surface {
                sharing: None,
                ..PRIVATE
            },
            Surface {
                allow_preview: false,
                ..PRIVATE
            },
        ] {
            for channel in [Channel::Push, Channel::InApp] {
                assert_eq!(render(Privacy::PrivateSurface, surface, channel), generic);
            }
        }
        assert_eq!(render(Privacy::Hidden, PRIVATE, Channel::InApp), generic);
        assert_eq!(render(Privacy::Hidden, PRIVATE, Channel::Push), generic);
        assert_eq!(render(Privacy::InAppOnly, PRIVATE, Channel::Push), generic);
        let full = json!({
            "category": "mail", "severity": "critical",
            "preview": {
                "subject": "Confidential subject",
                "body": "Private body",
                "sender": "sender@example.invalid"
            }
        });
        assert_eq!(render(Privacy::InAppOnly, PRIVATE, Channel::InApp), full);
        assert_eq!(
            render(Privacy::PrivateSurface, PRIVATE, Channel::Push),
            full
        );
    }

    #[test]
    fn reconnect_preserves_accessible_meeting_metadata_without_identifiers() {
        let a = Attempt {
            boundary: Boundary::Reconnect,
            item: Item::Meeting(MeetingId::new(42).unwrap()),
            ..attempt(1)
        };
        let prefs = Preferences {
            privacy: Privacy::Hidden,
            ..preferences(a)
        };
        for (severity, label) in [(Severity::Info, "info"), (Severity::Warning, "warning")] {
            let mut guard = Guard::new(a.binding).unwrap();
            let notification = Notification {
                severity,
                ..alert(a)
            };
            assert_eq!(
                wire(&mut guard, notification, fresh(a), Some(&prefs), 0),
                Ok(Some(json!({"category": "meeting", "severity": label})))
            );
        }
    }

    #[test]
    fn revoked_stale_or_unknown_checks_block_reconnect_and_delayed_grants() {
        let a = attempt(1);
        let prefs = preferences(a);
        for access in [Access::Revoked, Access::Stale, Access::Unknown] {
            let mut guard = Guard::new(a.binding).unwrap();
            let retry = Attempt {
                boundary: Boundary::Reconnect,
                ..attempt(2)
            };
            assert_eq!(
                wire(&mut guard, alert(retry), access, Some(&prefs), 0),
                Ok(None)
            );
            assert_eq!(
                wire(&mut guard, alert(a), fresh(a), Some(&prefs), 0),
                Err(Denial::ReusedCheck)
            );
        }
    }

    #[test]
    fn live_check_preferences_and_dispatch_must_agree_on_the_complete_scope() {
        let a = attempt(1);
        let b = a.binding;
        let mut guard = Guard::new(b).unwrap();
        let mut check = |request, checked, device| {
            wire(
                &mut guard,
                alert(request),
                fresh(checked),
                Some(&preferences(device)),
                0,
            )
        };
        for binding in [
            Binding { tenant_id: 9, ..b },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..b
            },
            Binding {
                account_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
        ] {
            let foreign = Attempt { binding, ..a };
            assert_eq!(check(foreign, foreign, foreign), Err(Denial::Scope));
            assert_eq!(check(a, foreign, a), Err(Denial::Scope));
            assert_eq!(check(a, a, foreign), Err(Denial::Scope));
        }
        let other = Attempt {
            terminal: id(8),
            ..a
        };
        assert_eq!(check(a, other, a), Err(Denial::Scope));
        assert_eq!(check(a, a, other), Err(Denial::Scope));
        let click = Attempt {
            boundary: Boundary::Click,
            ..a
        };
        assert_eq!(check(click, click, a), Err(Denial::Scope));
        assert!(check(a, a, a).unwrap().is_some());
    }
}
