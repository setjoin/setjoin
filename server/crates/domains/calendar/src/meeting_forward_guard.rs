//! Read-only preflight for an attendee forwarding an invitation or sending a
//! counter-proposal. Resolve aliases, expand groups and verify guest status
//! server-side. Require complete policy, roster and delivery evidence.
//!
//! Recheck the snapshot at enqueue. Commit one organizer notice with all
//! individual forwards, or send the proposal only to the organizer. Never
//! reuse the original message, its headers or its ATTENDEE list.
#![forbid(unsafe_code)]

use crate::attendee_limit_guard::{self, Policy};
use crate::ical_uid_dedup::MAX_ORGANIZER_BYTES;
use crate::invite_flood_guard::{MAX_RAW_ATTENDEES, MAX_RECIPIENTS};
use std::{collections::HashSet, fmt};

#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub organizer: &'a str,
    pub event_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visibility {
    Public,
    Internal,
    Private,
}

/// Trusted organizer copy for the effective occurrence. Include cancellation
/// of the master. The roster excludes the organizer.
pub struct Meeting<'a> {
    pub scope: Scope<'a>,
    pub attendees: &'a [&'a str],
    pub visibility: Visibility,
    pub cancelled: bool,
    pub forbid_forwarding: bool,
    pub allow_new_time_proposal: bool,
}

/// Directory evidence. A guest can have an address on an internal domain.
#[derive(Clone, Copy)]
pub struct Participant<'a> {
    pub mailbox: &'a str,
    pub is_guest: bool,
}

/// Authenticated attendee and the tenant in which they are acting.
#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub tenant_id: i64,
    pub participant: Participant<'a>,
}

pub enum Action<'a> {
    Forward {
        recipients: &'a [Participant<'a>],
        external_acknowledged: bool,
    },
    /// Permission to counter-propose only. No event edit or extra recipients.
    ProposeNewTime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidRoster,
    Unauthorized,
    Cancelled,
    ForwardingForbidden,
    ProposalForbidden,
    RecipientsRejected,
    AllocationFailed,
}

/// The organizer is the sole recipient of the notification in either case.
/// Each forwarded copy may name just its own recipient as an attendee.
#[must_use]
pub struct Admission<'a> {
    organizer: &'a str,
    forwards: &'a [Participant<'a>],
}

impl<'a> Admission<'a> {
    pub fn notify_organizer(&self) -> &'a str {
        self.organizer
    }

    pub fn is_proposal(&self) -> bool {
        self.forwards.is_empty()
    }

    /// One isolated envelope per item. No copies for a proposal.
    pub fn individual_forwards(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.forwards.iter().map(|recipient| recipient.mailbox)
    }
}

impl fmt::Debug for Admission<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("proposal", &self.is_proposal())
            .field("copies", &self.forwards.len())
            .finish_non_exhaustive()
    }
}

// Existing attendees are not delivery targets. Check their identity without
// suppressing an unrelated forward because a different attendee bounced.
fn roster_key(address: &str) -> Option<String> {
    if address.len() > MAX_ORGANIZER_BYTES {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return None;
    }
    setjoin_http_wire::input::domain(domain).ok()?;
    match url::Host::parse(domain).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(domain) => {
            Some(address.to_ascii_lowercase())
        }
        _ => None,
    }
}

fn roster(meeting: &Meeting<'_>) -> Result<HashSet<String>, Denial> {
    if meeting.attendees.len() > MAX_RAW_ATTENDEES {
        return Err(Denial::InvalidRoster);
    }
    let mut rows = HashSet::new();
    rows.try_reserve(meeting.attendees.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for address in meeting.attendees {
        let key = roster_key(address).ok_or(Denial::InvalidRoster)?;
        if key.eq_ignore_ascii_case(meeting.scope.organizer) || !rows.insert(key) {
            return Err(Denial::InvalidRoster);
        }
    }
    Ok(rows)
}

fn check_recipients(
    scope: Scope<'_>,
    policy: &Policy<'_>,
    existing: &HashSet<String>,
    restricted: bool,
    recipients: &[Participant<'_>],
    external_acknowledged: bool,
) -> Result<(), Denial> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(Denial::RecipientsRejected);
    }
    let mut addresses = Vec::new();
    addresses
        .try_reserve(recipients.len())
        .map_err(|_| Denial::AllocationFailed)?;
    addresses.extend(recipients.iter().map(|recipient| recipient.mailbox));
    let batch = attendee_limit_guard::Invite {
        tenant_id: scope.tenant_id,
        verified_organizer: scope.organizer,
        attendees: &addresses,
        external_acknowledged,
    };
    let admitted = attendee_limit_guard::admit(&batch, policy).map_err(|error| match error {
        attendee_limit_guard::Denial::AllocationFailed => Denial::AllocationFailed,
        _ => Denial::RecipientsRejected,
    })?;
    // The shared guard only removes duplicates and preserves order/spelling.
    // Require a one-to-one result before returning the original slice.
    if admitted.recipients() != addresses.as_slice()
        || admitted
            .recipients()
            .iter()
            .any(|address| existing.contains(&address.to_ascii_lowercase()))
    {
        return Err(Denial::RecipientsRejected);
    }
    // The shared guard already counts guests on external domains.
    let mut external = admitted.external_count();
    for guest in recipients.iter().filter(|recipient| recipient.is_guest) {
        let (_, domain) = guest
            .mailbox
            .split_once('@')
            .ok_or(Denial::RecipientsRejected)?;
        if policy
            .internal_domains
            .iter()
            .any(|name| name.eq_ignore_ascii_case(domain))
        {
            external = external.checked_add(1).ok_or(Denial::RecipientsRejected)?;
        }
    }
    if external > policy.max_external || (external != 0 && (restricted || !external_acknowledged)) {
        return Err(Denial::RecipientsRejected);
    }
    Ok(())
}

/// The claimed scope can only select the trusted meeting. The organizer
/// changes attendees through the ordinary organizer edit path.
pub fn evaluate<'a>(
    meeting: &Meeting<'a>,
    policy: &Policy<'_>,
    actor: Option<Actor<'_>>,
    claimed: Scope<'_>,
    action: Action<'a>,
) -> Result<Admission<'a>, Denial> {
    let scope = meeting.scope;
    if scope.tenant_id <= 0
        || scope.event_id <= 0
        || policy.tenant_id != scope.tenant_id
        || claimed.tenant_id != scope.tenant_id
        || claimed.event_id != scope.event_id
        || scope.organizer.len() > MAX_ORGANIZER_BYTES
        || !scope.organizer.eq_ignore_ascii_case(claimed.organizer)
    {
        return Err(Denial::InvalidScope);
    }
    let actor = actor
        .filter(|a| a.tenant_id == scope.tenant_id)
        .ok_or(Denial::Unauthorized)?;
    let sender = actor.participant;

    // Validate the whole policy, organizer notification address and sender
    // even for a proposal. Allow one existing external sender without
    // masking an invalid max_external greater than max_total.
    let sender_policy = Policy {
        max_external: policy.max_external.max(1),
        ..*policy
    };
    let sender_list = [sender.mailbox];
    let invite = attendee_limit_guard::Invite {
        tenant_id: scope.tenant_id,
        verified_organizer: scope.organizer,
        attendees: &sender_list,
        external_acknowledged: true,
    };
    let verified = attendee_limit_guard::admit(&invite, &sender_policy).map_err(|error| {
        use attendee_limit_guard::Denial as Reason;
        match error {
            Reason::InvalidPolicy | Reason::InvalidOrganizer => Denial::InvalidPolicy,
            Reason::AllocationFailed => Denial::AllocationFailed,
            _ => Denial::Unauthorized,
        }
    })?;
    let existing = roster(meeting)?;
    if !existing.contains(&sender.mailbox.to_ascii_lowercase()) {
        return Err(Denial::Unauthorized);
    }
    if meeting.cancelled {
        return Err(Denial::Cancelled);
    }

    let forwards: &[Participant<'_>] = match action {
        Action::ProposeNewTime => {
            if !meeting.allow_new_time_proposal {
                return Err(Denial::ProposalForbidden);
            }
            &[]
        }
        Action::Forward {
            recipients,
            external_acknowledged,
        } => {
            let restricted = meeting.visibility != Visibility::Public;
            if meeting.forbid_forwarding
                || (restricted && (sender.is_guest || verified.external_count() != 0))
            {
                return Err(Denial::ForwardingForbidden);
            }
            check_recipients(
                scope,
                policy,
                &existing,
                restricted,
                recipients,
                external_acknowledged,
            )?;
            recipients
        }
    };
    Ok(Admission {
        organizer: scope.organizer,
        forwards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 7,
        organizer: "Owner@team.test",
        event_id: 11,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_domains: &["TEAM.test", "second.test"],
        max_total: 2,
        max_external: 1,
        bounced: &["Failed@team.test"],
    };
    const MEETING: Meeting<'static> = Meeting {
        scope: SCOPE,
        attendees: &[
            "Member@Team.test",
            "other@team.test",
            "visitor@outside.test",
        ],
        visibility: Visibility::Public,
        cancelled: false,
        forbid_forwarding: false,
        allow_new_time_proposal: true,
    };
    const fn participant(mailbox: &str) -> Participant<'_> {
        Participant {
            mailbox,
            is_guest: false,
        }
    }
    const ACTOR: Actor<'static> = Actor {
        tenant_id: 7,
        participant: participant("member@TEAM.test"),
    };
    const LOCAL: Participant<'static> = participant("New@second.test");
    const EXTERNAL: Participant<'static> = participant("New@outside.test");

    fn forward<'a>(recipients: &'a [Participant<'a>]) -> Action<'a> {
        Action::Forward {
            recipients,
            external_acknowledged: true,
        }
    }

    fn check<'a>(meeting: &Meeting<'a>, action: Action<'a>) -> Result<Admission<'a>, Denial> {
        evaluate(meeting, &POLICY, Some(ACTOR), SCOPE, action)
    }

    #[test]
    fn isolated_copies_and_one_trusted_notification_destination() {
        let claimed = Scope {
            organizer: "OWNER@TEAM.TEST",
            ..SCOPE
        };
        let approved = evaluate(
            &MEETING,
            &POLICY,
            Some(ACTOR),
            claimed,
            forward(&[LOCAL, EXTERNAL]),
        )
        .unwrap();
        assert!(!approved.is_proposal());
        assert_eq!(approved.notify_organizer(), SCOPE.organizer);
        assert!(approved
            .individual_forwards()
            .eq([LOCAL.mailbox, EXTERNAL.mailbox]));
    }

    #[test]
    fn forwarding_and_proposal_permissions_are_independent() {
        for forbid_forwarding in [true, false] {
            for allow_new_time_proposal in [true, false] {
                let meeting = Meeting {
                    forbid_forwarding,
                    allow_new_time_proposal,
                    ..MEETING
                };
                let result = check(&meeting, forward(&[LOCAL]));
                if forbid_forwarding {
                    assert_eq!(result.unwrap_err(), ForwardingForbidden);
                } else {
                    assert!(result.is_ok());
                }
                let proposal = check(&meeting, Action::ProposeNewTime);
                if allow_new_time_proposal {
                    let approved = proposal.unwrap();
                    assert!(approved.is_proposal());
                    assert_eq!(approved.notify_organizer(), SCOPE.organizer);
                    assert_eq!(approved.individual_forwards().count(), 0);
                } else {
                    assert_eq!(proposal.unwrap_err(), ProposalForbidden);
                }
            }
        }
    }

    #[test]
    fn must_match_all_three_scope_fields_and_tenant_policy() {
        for claimed in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                event_id: 12,
                ..SCOPE
            },
            Scope {
                organizer: "else@team.test",
                ..SCOPE
            },
            Scope {
                organizer: "owner@team.test\t",
                ..SCOPE
            },
        ] {
            assert_eq!(
                evaluate(&MEETING, &POLICY, Some(ACTOR), claimed, forward(&[])).unwrap_err(),
                InvalidScope
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                event_id: -1,
                ..SCOPE
            },
        ] {
            let meeting = Meeting { scope, ..MEETING };
            let policy = Policy {
                tenant_id: scope.tenant_id,
                ..POLICY
            };
            let actor = Actor {
                tenant_id: scope.tenant_id,
                ..ACTOR
            };
            assert_eq!(
                evaluate(
                    &meeting,
                    &policy,
                    Some(actor),
                    scope,
                    Action::ProposeNewTime
                )
                .unwrap_err(),
                InvalidScope
            );
        }
        let policy = Policy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(
            evaluate(&MEETING, &policy, Some(ACTOR), SCOPE, forward(&[LOCAL])).unwrap_err(),
            InvalidScope
        );
    }

    #[test]
    fn only_verified_invitees_can_learn_cancellation() {
        let cancelled = Meeting {
            cancelled: true,
            ..MEETING
        };
        for actor in [
            None,
            Some(Actor {
                tenant_id: 8,
                ..ACTOR
            }),
            Some(Actor {
                participant: LOCAL,
                ..ACTOR
            }),
            Some(Actor {
                participant: participant(SCOPE.organizer),
                ..ACTOR
            }),
        ] {
            assert_eq!(
                evaluate(&cancelled, &POLICY, actor, SCOPE, forward(&[LOCAL])).unwrap_err(),
                Unauthorized
            );
        }
        for action in [forward(&[LOCAL]), Action::ProposeNewTime] {
            assert_eq!(check(&cancelled, action).unwrap_err(), Cancelled);
        }
    }

    #[test]
    fn zero_external_limit_applies_to_new_recipients_only() {
        let policy = Policy {
            max_external: 0,
            ..POLICY
        };
        let visitor = Some(Actor {
            participant: participant("VISITOR@outside.test"),
            ..ACTOR
        });
        let internal_forward = || Action::Forward {
            recipients: &[LOCAL],
            external_acknowledged: false,
        };
        assert!(evaluate(&MEETING, &policy, visitor, SCOPE, Action::ProposeNewTime).is_ok());
        assert!(evaluate(&MEETING, &policy, visitor, SCOPE, internal_forward()).is_ok());
        assert_eq!(
            evaluate(&MEETING, &policy, visitor, SCOPE, forward(&[EXTERNAL])).unwrap_err(),
            RecipientsRejected
        );
        for visibility in [Visibility::Internal, Visibility::Private] {
            let restricted = Meeting {
                visibility,
                ..MEETING
            };
            assert_eq!(
                evaluate(&restricted, &policy, visitor, SCOPE, internal_forward()).unwrap_err(),
                ForwardingForbidden
            );
        }
        let cancelled = Meeting {
            cancelled: true,
            ..MEETING
        };
        for action in [internal_forward(), Action::ProposeNewTime] {
            assert_eq!(
                evaluate(&cancelled, &policy, visitor, SCOPE, action).unwrap_err(),
                Cancelled
            );
        }
    }

    #[test]
    fn public_meetings_count_each_guest_once_and_require_acknowledgement() {
        const GUEST: Participant<'static> = Participant {
            is_guest: true,
            mailbox: "guest@TEAM.test",
        };
        let unconfirmed = Action::Forward {
            recipients: &[GUEST],
            external_acknowledged: false,
        };
        assert_eq!(
            check(&MEETING, unconfirmed).unwrap_err(),
            RecipientsRejected
        );
        let policy = Policy {
            max_external: 0,
            ..POLICY
        };
        assert_eq!(
            evaluate(&MEETING, &policy, Some(ACTOR), SCOPE, forward(&[GUEST])).unwrap_err(),
            RecipientsRejected
        );
        assert_eq!(
            check(&MEETING, forward(&[GUEST, EXTERNAL])).unwrap_err(),
            RecipientsRejected
        );
        assert!(check(&MEETING, forward(&[GUEST, LOCAL])).is_ok());
        let external_guest = Participant {
            is_guest: true,
            ..EXTERNAL
        };
        assert!(check(&MEETING, forward(&[external_guest])).is_ok());
    }

    #[test]
    fn restricted_meetings_check_both_ends_even_with_acknowledgement() {
        for visibility in [Visibility::Internal, Visibility::Private] {
            let meeting = Meeting {
                visibility,
                ..MEETING
            };
            assert!(check(&meeting, forward(&[LOCAL])).is_ok());
            for participant in [
                Participant {
                    is_guest: true,
                    ..ACTOR.participant
                },
                participant("VISITOR@outside.test"),
            ] {
                let actor = Actor {
                    participant,
                    ..ACTOR
                };
                assert_eq!(
                    evaluate(&meeting, &POLICY, Some(actor), SCOPE, forward(&[LOCAL])).unwrap_err(),
                    ForwardingForbidden
                );
            }
            for target in [
                Participant {
                    is_guest: true,
                    ..LOCAL
                },
                EXTERNAL,
                participant("user@sub.team.test"),
                participant("user@team.test.evil"),
            ] {
                assert_eq!(
                    check(&meeting, forward(&[participant("ok@team.test"), target])).unwrap_err(),
                    RecipientsRejected
                );
            }
        }
    }

    #[test]
    fn no_partial_delivery_or_recipient_specific_refusal() {
        for target in [
            "MEMBER@team.test",
            "oWner@team.test",
            "OTHER@Team.Test",
            "new@SECOND.TEST",
            "FAILED@TEAM.test",
            "PostMaster+tag@team.test",
            "BOUNCES@team.test",
        ] {
            assert_eq!(
                check(&MEETING, forward(&[LOCAL, participant(target)])).unwrap_err(),
                RecipientsRejected
            );
        }
        let unconfirmed = Action::Forward {
            recipients: &[EXTERNAL],
            external_acknowledged: false,
        };
        assert_eq!(
            check(&MEETING, unconfirmed).unwrap_err(),
            RecipientsRejected
        );
        assert_eq!(
            check(
                &MEETING,
                forward(&[EXTERNAL, participant("extra@outside.test")])
            )
            .unwrap_err(),
            RecipientsRejected
        );
    }

    #[test]
    fn validate_policy_and_delivery_before_action_flags() {
        let meeting = Meeting {
            forbid_forwarding: true,
            ..MEETING
        };
        for policy in [
            Policy {
                max_total: 0,
                ..POLICY
            },
            Policy {
                max_external: 3,
                ..POLICY
            },
            Policy {
                internal_domains: &["team.test", "0x7f.0x1"],
                ..POLICY
            },
            Policy {
                bounced: &["u@xn--a.test"],
                ..POLICY
            },
            Policy {
                bounced: &["OWNER@team.test"],
                ..POLICY
            },
        ] {
            for action in [Action::ProposeNewTime, forward(&[])] {
                assert_eq!(
                    evaluate(&meeting, &policy, Some(ACTOR), SCOPE, action).unwrap_err(),
                    InvalidPolicy
                );
            }
        }
        let policy = Policy {
            bounced: &["MEMBER@team.test"],
            ..POLICY
        };
        assert_eq!(
            evaluate(
                &MEETING,
                &policy,
                Some(ACTOR),
                SCOPE,
                Action::ProposeNewTime
            )
            .unwrap_err(),
            Unauthorized
        );
    }

    #[test]
    fn invalid_addresses_and_ambiguous_rosters_fail_closed() {
        let long_local = format!("{}@team.test", "a".repeat(65));
        for address in [
            "a@0x7f.0x1",
            "a@127.1",
            "a@xn--a.test",
            "a@team%2etest",
            "a@team.test\r\n",
            "a\t@team.test",
            "a..b@team.test",
            "a\u{202e}@team.test",
            "a@team.test\u{e0061}",
            &long_local,
        ] {
            let roster = [ACTOR.participant.mailbox, address];
            let meeting = Meeting {
                attendees: &roster,
                ..MEETING
            };
            assert_eq!(
                check(&meeting, Action::ProposeNewTime).unwrap_err(),
                InvalidRoster
            );
            assert_eq!(
                check(&MEETING, forward(&[participant(address)])).unwrap_err(),
                RecipientsRejected
            );
        }
        for attendees in [
            &["member@team.test", "MEMBER@TEAM.test"],
            &["member@team.test", "owner@TEAM.test"],
        ] {
            let meeting = Meeting {
                attendees,
                ..MEETING
            };
            assert_eq!(
                check(&meeting, forward(&[LOCAL])).unwrap_err(),
                InvalidRoster
            );
        }
    }

    #[test]
    fn bounded_inputs_and_tenant_caps() {
        let oversized = [LOCAL; MAX_RECIPIENTS + 1];
        let too_many = [LOCAL, EXTERNAL, participant("another@team.test")];
        for recipients in [&[], oversized.as_slice(), too_many.as_slice()] {
            assert_eq!(
                check(&MEETING, forward(recipients)).unwrap_err(),
                RecipientsRejected
            );
        }
        let attendees = ["member@team.test"; MAX_RAW_ATTENDEES + 1];
        let meeting = Meeting {
            attendees: &attendees,
            ..MEETING
        };
        assert_eq!(
            check(&meeting, Action::ProposeNewTime).unwrap_err(),
            InvalidRoster
        );
    }

    #[test]
    fn diagnostics_omit_addresses_and_arbitrary_input() {
        let accepted = check(&MEETING, forward(&[LOCAL, EXTERNAL]));
        let invalid = [participant("Confidential review <private@team.test>")];
        let denied = check(&MEETING, forward(&invalid));
        assert!(accepted.is_ok() && denied.is_err());
        for text in [format!("{accepted:#?}"), format!("{denied:?}")] {
            for fragment in [
                "@",
                "Owner",
                "Member",
                "team.test",
                "outside",
                "New",
                "Confidential",
                "private",
            ] {
                assert!(!text.contains(fragment));
            }
        }
    }
}
