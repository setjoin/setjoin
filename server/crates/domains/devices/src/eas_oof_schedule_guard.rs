//! ActiveSync SetOofMessage for one enrollment and owner mailbox. Serialize
//! admission with policy changes and replacement. Replay committed terminal
//! evidence before reuse after restart, even for failed requests.
//! Persist only the returned plain text, escaping it at any HTML sink.
//! Delivery still checks the live audience, suppression headers and sender
//! history. Editing a reply must never clear that history.
#![forbid(unsafe_code)]

use crate::eas_oof_settings_guard as settings;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_oof_and_settings::{
    Duration, ExternalAudience, Message, OofState, Reply, Set, MAX_REPLY_BYTES,
};
use setjoin_http_wire::eas_sync::RemoteWipe;
pub use settings::{Denial, Device, Policy, MAX_HORIZON_SECONDS};
use std::borrow::Cow;
use std::fmt;

/// Fresh server evidence for this mailbox. When external replies are
/// disabled, supply ExternalAudience::None as the tenant ceiling.
#[derive(Clone, Copy)]
pub struct Access {
    pub device: Device,
    pub policy: Policy,
    pub can_set: bool,
    /// True only when replies use a null reverse path, mark Auto-Submitted
    /// as auto-replied and enforce automatic response suppression.
    pub loop_protection: bool,
}

#[derive(Clone, Copy)]
struct Principal {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox: MailboxId,
    guest: bool,
    impersonated: bool,
    agent: bool,
    owner: bool,
}

impl Principal {
    fn require_direct_user(self, binding: Binding, mailbox: MailboxId) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || !self.owner
            || self.tenant != Some(binding.tenant_id)
            || self.user.0 != binding.enrollment.owner
            || self.user.1 == Generation(0)
            || self.mailbox_actor != self.user
            || self.mailbox != mailbox
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct PlainMessage<'a> {
    pub enabled: bool,
    pub text: Option<Cow<'a, str>>,
}

impl PlainMessage<'_> {
    fn as_message(&self) -> Message<'_> {
        Message {
            enabled: self.enabled,
            reply: self.text.as_deref().map(Reply::Text),
        }
    }
}

/// Complete replacement, including disabled drafts. Never substitute the
/// internal message for an absent external one.
#[must_use]
pub struct Replacement<'a> {
    pub state: OofState,
    pub duration: Option<Duration<'a>>,
    pub audience: ExternalAudience,
    pub internal: Option<PlainMessage<'a>>,
    pub external_known: Option<PlainMessage<'a>>,
    pub external_unknown: Option<PlainMessage<'a>>,
}

impl fmt::Debug for Replacement<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Replacement(REDACTED)")
    }
}

pub struct Guard {
    binding: Binding,
    mailbox: MailboxId,
    closed: Option<Denial>,
    settings: settings::Guard,
}

impl Guard {
    pub fn new(binding: Binding, mailbox: MailboxId) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            mailbox,
            closed: None,
            settings: settings::Guard::new(binding)?,
        })
    }

    /// Feed committed enrollment changes even without a settings request.
    /// Only matching evidence can reveal or latch a permanent stop.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            ) {
            Denial::WipeFenced
        } else if device.state == Some(State::Revoked) {
            Denial::Revoked
        } else {
            return Ok(());
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Pass fresh sealed principals from the same request and UTC Unix seconds.
    /// Plain bodies reject literal '<'. HTML accepts only basic lowercase
    /// formatting without attributes and a small set of named entities.
    pub fn set<'a>(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        access: Access,
        now: i64,
        set: Set<'a>,
    ) -> Result<Replacement<'a>, Denial> {
        let principal = Principal {
            tenant: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
            owner: mailbox.authority().is_owner(),
        };
        self.admit(principal, access, now, set)
    }

    fn admit<'a>(
        &mut self,
        principal: Principal,
        access: Access,
        now: i64,
        set: Set<'a>,
    ) -> Result<Replacement<'a>, Denial> {
        self.observe(access.device)?;
        principal.require_direct_user(self.binding, self.mailbox)?;
        let policy = access.policy;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if access.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if !access.can_set || (!access.loop_protection && set.state != OofState::Disabled) {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now.checked_add(MAX_HORIZON_SECONDS).is_none() {
            return Err(Denial::InvalidClock);
        }

        let internal = plain(set.internal, policy.max_internal_bytes)?;
        let external_known = plain(set.external_known, policy.max_external_bytes)?;
        let external_unknown = plain(set.external_unknown, policy.max_external_bytes)?;
        // Distinct bounded HTML slots must not collapse into a wider audience
        // just because they render to identical text.
        set.external_audience()
            .map_err(|_| Denial::ExternalDenied)?;

        // Reuse the canonical checked [start, end) duration and horizon,
        // monotonic admission clock, audience ceiling and Unicode checks.
        // Only this final step can advance the clock.
        let audience = self.settings.set(
            settings::Access {
                actor: principal.user.0,
                device: access.device,
                can_get: false,
                can_set: access.can_set,
                policy,
            },
            now,
            Set {
                internal: internal.as_ref().map(PlainMessage::as_message),
                external_known: external_known.as_ref().map(PlainMessage::as_message),
                external_unknown: external_unknown.as_ref().map(PlainMessage::as_message),
                ..set
            },
        )?;
        Ok(Replacement {
            state: set.state,
            duration: set.duration,
            audience,
            internal,
            external_known,
            external_unknown,
        })
    }
}

fn plain(message: Option<Message<'_>>, limit: usize) -> Result<Option<PlainMessage<'_>>, Denial> {
    let Some(message) = message else {
        return Ok(None);
    };
    let text = match message.reply {
        None => None,
        Some(Reply::Text(raw) | Reply::HtmlNeedsSanitization(raw))
            if raw.len() > MAX_REPLY_BYTES || raw.len() > limit =>
        {
            return Err(Denial::InvalidReply);
        }
        Some(Reply::Text(raw)) if raw.contains('<') => return Err(Denial::InvalidReply),
        Some(Reply::Text(raw)) => Some(Cow::Borrowed(raw)),
        Some(Reply::HtmlNeedsSanitization(raw)) => Some(Cow::Owned(html_to_text(raw)?)),
    };
    Ok(Some(PlainMessage {
        enabled: message.enabled,
        text,
    }))
}

// Recognize only exact, attribute-free formatting tokens. Every replacement
// shrinks in bytes or copies one scalar. No recursion or second decoding.
fn html_to_text(raw: &str) -> Result<String, Denial> {
    let mut text = String::new();
    text.try_reserve(raw.len())
        .map_err(|_| Denial::InvalidReply)?;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '<' => {
                let (tag, rest) = chars.as_str().split_once('>').ok_or(Denial::InvalidReply)?;
                match tag {
                    "br" | "br/" | "br /" => text.push('\n'),
                    "p" | "/p" | "div" | "/div" => {
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                    }
                    "b" | "/b" | "i" | "/i" | "strong" | "/strong" | "em" | "/em" => {}
                    _ => return Err(Denial::InvalidReply),
                }
                chars = rest.chars();
            }
            '&' => {
                let (entity, rest) = chars.as_str().split_once(';').ok_or(Denial::InvalidReply)?;
                text.push(match entity {
                    "amp" => '&',
                    "quot" => '"',
                    "apos" => '\'',
                    "nbsp" => ' ',
                    _ => return Err(Denial::InvalidReply),
                });
                chars = rest.chars();
            }
            _ => text.push(c),
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (Guard, Principal, Access) {
        let binding = binding(1, 2, 3, 4);
        let mailbox = MailboxId::new(5).unwrap();
        let user = (binding.enrollment.owner, Generation(6));
        let principal = Principal {
            tenant: Some(1),
            user,
            mailbox_actor: user,
            mailbox,
            guest: false,
            impersonated: false,
            agent: false,
            owner: true,
        };
        let access = Access {
            device: Device {
                binding,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            policy: Policy {
                tenant_id: 1,
                max_horizon_seconds: 60,
                max_internal_bytes: 128,
                max_external_bytes: 64,
                max_external_audience: ExternalAudience::Known,
            },
            can_set: true,
            loop_protection: true,
        };
        (Guard::new(binding, mailbox).unwrap(), principal, access)
    }

    fn html(raw: &str) -> Message<'_> {
        Message {
            enabled: true,
            reply: Some(Reply::HtmlNeedsSanitization(raw)),
        }
    }

    const CLEAR: Set<'static> = Set {
        state: OofState::Disabled,
        duration: None,
        internal: None,
        external_known: None,
        external_unknown: None,
    };
    const START: &str = "1970-01-01T00:00:01Z";
    const END: &str = "1970-01-01T00:01:01Z";
    const SCHEDULE: Set<'static> = Set {
        state: OofState::Scheduled,
        duration: Some(Duration {
            start: START,
            end: END,
        }),
        internal: Some(Message {
            enabled: true,
            reply: Some(Reply::Text("Away")),
        }),
        ..CLEAR
    };

    #[test]
    fn direct_owner_and_both_generations_are_required() {
        let (mut guard, p, access) = fixture();
        let foreign = (ActorId::new(9).unwrap(), p.user.1);
        let zero = (p.user.0, Generation(0));
        for denied in [
            Principal { guest: true, ..p },
            Principal {
                impersonated: true,
                ..p
            },
            Principal { agent: true, ..p },
            Principal { owner: false, ..p },
            Principal { tenant: None, ..p },
            Principal {
                tenant: Some(2),
                ..p
            },
            Principal {
                user: foreign,
                mailbox_actor: foreign,
                ..p
            },
            Principal {
                mailbox_actor: foreign,
                ..p
            },
            Principal {
                user: zero,
                mailbox_actor: zero,
                ..p
            },
            Principal {
                mailbox_actor: (p.user.0, Generation(7)),
                ..p
            },
            Principal {
                mailbox: MailboxId::new(9).unwrap(),
                ..p
            },
        ] {
            assert_eq!(
                guard.admit(denied, access, 9, SCHEDULE).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard
                .admit(
                    p,
                    Access {
                        can_set: false,
                        ..access
                    },
                    9,
                    CLEAR
                )
                .err(),
            Some(Denial::Forbidden)
        );
        assert!(guard.admit(p, access, 1, SCHEDULE).is_ok());
    }

    #[test]
    fn foreign_wipes_cannot_close_or_probe_and_nonterminal_blocks_can_clear() {
        let (mut guard, p, mut access) = fixture();
        assert!(Guard::new(binding(0, 2, 3, 4), p.mailbox).is_err());
        for other in [
            binding(9, 2, 3, 4),
            binding(1, 9, 3, 4),
            binding(1, 2, 9, 4),
            binding(1, 2, 3, 9),
        ] {
            let wiped = Device {
                binding: other,
                remote_wipe: RemoteWipe::Wiped,
                ..access.device
            };
            assert_eq!(guard.observe(wiped), Err(Denial::BindingMismatch));
        }
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            access.device.state = state;
            assert_eq!(
                guard.admit(p, access, 9, CLEAR).err(),
                Some(Denial::DeviceNotAllowed)
            );
        }
        access.device.state = Some(State::Allowed);
        assert!(guard.admit(p, access, 0, CLEAR).is_ok());
    }

    #[test]
    fn terminal_evidence_latches_before_bad_clocks_policy_and_authorization() {
        for (state, remote_wipe) in [
            (Some(State::WipeRequested(None)), RemoteWipe::None),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
            ),
            (None, RemoteWipe::Pending),
            (Some(State::Blocked), RemoteWipe::Acked),
            (Some(State::Allowed), RemoteWipe::Wiped),
            (Some(State::Revoked), RemoteWipe::None),
        ] {
            let reason = if state == Some(State::Revoked) {
                Denial::Revoked
            } else {
                Denial::WipeFenced
            };
            for now in [-1, i64::MAX] {
                let (mut guard, p, good) = fixture();
                let mut bad = good;
                bad.device.state = state;
                bad.device.remote_wipe = remote_wipe;
                bad.policy.tenant_id = 9;
                bad.policy.max_horizon_seconds = i64::MAX;
                bad.can_set = false;
                let denied = Principal { guest: true, ..p };
                assert_eq!(guard.admit(denied, bad, now, CLEAR).err(), Some(reason));
                bad.device.state = None;
                bad.device.remote_wipe = RemoteWipe::None;
                assert_eq!(guard.admit(p, bad, -1, CLEAR).err(), Some(reason));
                bad.device.remote_wipe = RemoteWipe::Wiped;
                assert_eq!(guard.observe(bad.device), Err(reason));
                assert_eq!(guard.admit(p, good, 1, SCHEDULE).err(), Some(reason));
                bad.device.binding = binding(1, 2, 3, 9);
                assert_eq!(guard.observe(bad.device), Err(Denial::BindingMismatch));
            }
        }
    }

    #[test]
    fn exact_horizon_half_open_expiry_and_fractional_overruns() {
        let (mut guard, p, access) = fixture();
        assert_eq!(
            guard
                .admit(
                    p,
                    access,
                    1,
                    Set {
                        duration: None,
                        ..SCHEDULE
                    }
                )
                .err(),
            Some(Denial::InvalidWindow)
        );
        for (start, end, now) in [
            (START, START, 1),
            (END, START, 1),
            ("1970-02-30T00:00:00Z", END, 1),
            ("1969-12-31T23:59:59Z", START, 0),
            ("1970-01-01T00:00:00.999999999Z", END, 1),
            (END, "1970-01-01T00:01:01.000000001Z", 1),
            (START, END, 61),
        ] {
            let set = Set {
                duration: Some(Duration { start, end }),
                ..SCHEDULE
            };
            assert_eq!(
                guard.admit(p, access, now, set).err(),
                Some(Denial::InvalidWindow)
            );
        }
        assert!(guard.admit(p, access, 1, SCHEDULE).is_ok());
        assert!(guard.admit(p, access, 60, SCHEDULE).is_ok());
        assert_eq!(
            guard.admit(p, access, 59, CLEAR).err(),
            Some(Denial::InvalidClock)
        );
    }

    #[test]
    fn bad_policy_or_clock_never_advances_admission() {
        let (mut guard, p, access) = fixture();
        for now in [i64::MIN, -1, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                guard.admit(p, access, now, CLEAR).err(),
                Some(Denial::InvalidClock)
            );
        }
        let policy = access.policy;
        let mut foreign = access;
        foreign.policy.tenant_id = 2;
        assert_eq!(
            guard.admit(p, foreign, 9, CLEAR).err(),
            Some(Denial::BindingMismatch)
        );
        for invalid in [
            Policy {
                max_horizon_seconds: 0,
                ..policy
            },
            Policy {
                max_horizon_seconds: MAX_HORIZON_SECONDS + 1,
                ..policy
            },
            Policy {
                max_internal_bytes: usize::MAX,
                ..policy
            },
            Policy {
                max_external_bytes: 0,
                ..policy
            },
            Policy {
                max_external_bytes: MAX_REPLY_BYTES + 1,
                ..policy
            },
        ] {
            let bad = Access {
                policy: invalid,
                ..access
            };
            assert_eq!(
                guard.admit(p, bad, 9, CLEAR).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert!(guard.admit(p, access, 0, CLEAR).is_ok());
    }

    #[test]
    fn wire_byte_ceiling_applies_before_stripping_markup() {
        let (mut guard, p, mut access) = fixture();
        access.policy.max_internal_bytes = MAX_REPLY_BYTES;
        let mut body = "<br>".repeat(MAX_REPLY_BYTES / 4 - 1);
        body.push_str("Away");
        let exact = Set {
            internal: Some(html(&body)),
            ..SCHEDULE
        };
        assert!(guard.admit(p, access, 1, exact).is_ok());
        body.push('!');
        let over = Set {
            internal: Some(html(&body)),
            ..SCHEDULE
        };
        assert_eq!(
            guard.admit(p, access, 9, over).err(),
            Some(Denial::InvalidReply)
        );
        assert!(guard.admit(p, access, 1, CLEAR).is_ok());
    }

    #[test]
    fn no_loop_protection_blocks_activation_but_allows_clearing() {
        let (mut guard, p, mut access) = fixture();
        access.loop_protection = false;
        for set in [
            SCHEDULE,
            Set {
                state: OofState::Enabled,
                duration: None,
                ..SCHEDULE
            },
        ] {
            assert_eq!(
                guard.admit(p, access, 9, set).err(),
                Some(Denial::Forbidden)
            );
        }
        assert!(guard.admit(p, access, 0, CLEAR).is_ok());
    }

    #[test]
    fn external_policy_applies_to_each_slot_before_and_after_conversion() {
        let (mut guard, p, mut access) = fixture();
        let known = Set {
            external_known: Some(html("<b>Out</b>")),
            ..SCHEDULE
        };
        let all = Set {
            external_unknown: known.external_known,
            ..known
        };
        access.policy.max_external_audience = ExternalAudience::None;
        for set in [
            known,
            all,
            Set {
                state: OofState::Disabled,
                ..known
            },
        ] {
            assert_eq!(
                guard.admit(p, access, 1, set).err(),
                Some(Denial::ExternalDenied)
            );
        }
        assert!(guard.admit(p, access, 1, SCHEDULE).is_ok());
        access.policy.max_external_audience = ExternalAudience::Known;
        assert_eq!(
            guard.admit(p, access, 1, known).unwrap().audience,
            ExternalAudience::Known
        );
        assert_eq!(
            guard.admit(p, access, 1, all).err(),
            Some(Denial::ExternalDenied)
        );
        access.policy.max_external_audience = ExternalAudience::All;
        for set in [
            Set {
                external_known: None,
                ..all
            },
            Set {
                external_unknown: Some(html("<i>Out</i>")),
                ..all
            },
        ] {
            assert_eq!(
                guard.admit(p, access, 1, set).err(),
                Some(Denial::ExternalDenied)
            );
        }
        let result = guard.admit(p, access, 1, all).unwrap();
        assert_eq!(result.audience, ExternalAudience::All);
        assert_eq!(
            result.external_unknown.unwrap().text.as_deref(),
            Some("Out")
        );
    }

    #[test]
    fn formatting_becomes_literal_text_and_diagnostics_are_redacted() {
        let (mut guard, p, access) = fixture();
        let set = Set {
            internal: Some(html(
                "<p>Private &amp; <b>away</b><br/>me@example.invalid</p>",
            )),
            ..SCHEDULE
        };
        let result = guard.admit(p, access, 1, set);
        assert_eq!(format!("{result:?}"), "Ok(Replacement(REDACTED))");
        assert_eq!(
            result.unwrap().internal.unwrap().text.as_deref(),
            Some("Private & away\nme@example.invalid\n")
        );
        let bad = Set {
            internal: Some(html("<script>me@example.invalid</script>")),
            ..set
        };
        assert_eq!(
            format!("{:?}", guard.admit(p, access, 1, bad)),
            "Err(InvalidReply)"
        );
    }

    #[test]
    fn active_content_and_invisible_characters_fail_even_in_disabled_drafts() {
        let (mut guard, p, access) = fixture();
        for raw in [
            "<ScRiPt>x</ScRiPt>",
            "<svg/onload=x>",
            "<img src=x>",
            "<p onclick=x>hi",
            "<a href='javascript:x'>x</a>",
            "<!--x-->",
            "<style>x</style>",
            "<b",
            "&#x202e;",
            "&lt;script&gt;",
            "x\0",
            "x\u{85}",
            "x\u{34f}",
            "x\u{200b}",
            "x\u{202e}",
            "x\u{2066}",
            "x\u{115f}",
            "x\u{1160}",
            "x\u{3164}",
            "x\u{ffa0}",
            "x\u{fe00}",
            "x\u{fe0f}",
            "x\u{e0100}",
            "x\u{e0fff}",
        ] {
            let draft = Message {
                enabled: false,
                ..html(raw)
            };
            for set in [
                Set {
                    internal: Some(html(raw)),
                    ..SCHEDULE
                },
                Set {
                    external_known: Some(html(raw)),
                    ..SCHEDULE
                },
                Set {
                    external_unknown: Some(draft),
                    ..CLEAR
                },
            ] {
                assert_eq!(
                    guard.admit(p, access, 9, set).err(),
                    Some(Denial::InvalidReply)
                );
            }
        }
        let mut limited = access;
        limited.policy.max_internal_bytes = 4;
        for reply in [
            None,
            Some(Reply::Text("界界")),
            Some(Reply::HtmlNeedsSanitization("<b>x</b>")),
        ] {
            let set = Set {
                internal: Some(Message {
                    enabled: true,
                    reply,
                }),
                ..SCHEDULE
            };
            assert_eq!(
                guard.admit(p, limited, 9, set).err(),
                Some(Denial::InvalidReply)
            );
        }
        for reply in [
            Reply::Text("<script>x</script>"),
            Reply::Text("x\u{e0100}"),
            Reply::HtmlNeedsSanitization("<p>&nbsp;</p>"),
        ] {
            let set = Set {
                internal: Some(Message {
                    enabled: true,
                    reply: Some(reply),
                }),
                ..SCHEDULE
            };
            assert_eq!(
                guard.admit(p, access, 9, set).err(),
                Some(Denial::InvalidReply)
            );
        }
        assert!(guard.admit(p, limited, 1, SCHEDULE).is_ok());
    }
}
