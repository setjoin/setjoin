//! Read-only RSVP decisions for one decoded METHOD:REPLY and one organizer copy.
//! Reject ambiguous singleton properties, unsupported PARTSTATs and malformed
//! dates before calling. Preserve every ATTENDEE. Resolve aliases to canonical
//! ASCII mailboxes and authenticate the sender independently of the message.
//! The writer must recheck the invitation, grants and prior reply atomically.
#![forbid(unsafe_code)]

use crate::ical_uid_dedup::{ComponentKey, RecurrenceId, MAX_ORGANIZER_BYTES, MAX_UID_BYTES};
use std::collections::BTreeMap;

pub const MAX_ATTENDEES: usize = 5_000;
// UTC Unix seconds for years 0001 through 9999, as in ical_uid_dedup.
const VALID_SECONDS: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartStat<'a> {
    Accepted,
    Tentative,
    Declined,
    /// Exactly one DELEGATED-TO. This cannot grant or transfer authority.
    Delegated {
        to: &'a str,
    },
}

/// Per-attendee replay state for this exact component. SEQUENCE echoes the
/// organizer revision and DTSTAMP belongs solely to the responding attendee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    pub sequence: i32,
    pub dtstamp: i64,
    pub partstat: PartStat<'a>,
}

#[derive(Clone, Copy, Debug)]
pub struct Attendee<'a> {
    pub mailbox: &'a str,
    /// Live, organizer-approved delegation on this invitation.
    pub delegated_from: Option<&'a str>,
    pub last_reply: Option<Response<'a>>,
}

/// Trusted snapshot for the exact authorized calendar and effective instance.
/// Include master cancellation even when an override still appears active.
#[derive(Clone, Copy, Debug)]
pub struct Invitation<'a> {
    pub key: ComponentKey<'a>,
    pub organizer: &'a str,
    pub sequence: i32,
    pub dtstamp: i64,
    pub series_cancelled: bool,
    pub instance_cancelled: bool,
    pub attendees: &'a [Attendee<'a>],
}

#[derive(Clone, Copy, Debug)]
pub struct ReplyAttendee<'a> {
    pub mailbox: &'a str,
    pub sent_by: Option<&'a str>,
    pub delegated_from: Option<&'a str>,
    pub partstat: PartStat<'a>,
}

/// Untrusted message fields. Use zero only for an absent SEQUENCE and
/// require an explicit UTC DTSTAMP. A local RSVP uses the verified actor
/// as From and the server clock for DTSTAMP.
#[derive(Clone, Copy, Debug)]
pub struct Reply<'a> {
    pub key: ComponentKey<'a>,
    pub organizer: &'a str,
    pub from: &'a str,
    pub sequence: i32,
    pub dtstamp: i64,
    pub attendees: &'a [ReplyAttendee<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision<'a> {
    /// Only this attendee's PARTSTAT and replay state may change.
    Update {
        key: ComponentKey<'a>,
        attendee: &'a str,
        response: Response<'a>,
    },
    Duplicate,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyError {
    Unauthenticated,
    SenderMismatch,
    InvalidKey,
    KeyMismatch,
    OrganizerMismatch,
    OrganizerAsAttendee,
    InvalidRoster,
    NotInvited,
    ExpectedOneAttendee,
    InvalidDelegation,
    Cancelled,
    InvalidSequence,
    FutureSequence,
    InvalidDtstamp,
    ConflictingReply,
}

// Same dot-atom and DNS label limits as ical_uid_dedup. Never trim, strip a
// mailto prefix or interpret a display name at this authority boundary.
fn valid_mailbox(value: &str) -> bool {
    if value.len() > MAX_ORGANIZER_BYTES {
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
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.len() <= 255
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_key(key: ComponentKey<'_>) -> bool {
    key.calendar_id > 0
        && key.uid.len() <= MAX_UID_BYTES
        && !key.uid.trim().is_empty()
        && !key.uid.chars().any(char::is_control)
        && match key.recurrence_id {
            None => true,
            Some(RecurrenceId::Date(t)) => VALID_SECONDS.contains(&t) && t % 86_400 == 0,
            Some(RecurrenceId::DateTime(t)) => VALID_SECONDS.contains(&t),
        }
}

type Roster<'a> = BTreeMap<String, &'a Attendee<'a>>;

// Fold case only to reject ambiguous rosters. Authority requires exact equality.
fn lookup<'a>(roster: &Roster<'a>, mailbox: &str) -> Option<&'a Attendee<'a>> {
    if !valid_mailbox(mailbox) {
        return None;
    }
    roster
        .get(&mailbox.to_ascii_lowercase())
        .copied()
        .filter(|row| row.mailbox == mailbox)
}

fn roster<'a>(invite: &Invitation<'a>, now: i64) -> Result<Roster<'a>, ReplyError> {
    if invite.attendees.len() > MAX_ATTENDEES {
        return Err(ReplyError::InvalidRoster);
    }
    let mut rows = Roster::new();
    for row in invite.attendees {
        if !valid_mailbox(row.mailbox)
            || rows.insert(row.mailbox.to_ascii_lowercase(), row).is_some()
        {
            return Err(ReplyError::InvalidRoster);
        }
        if let Some(last) = row.last_reply {
            if !(0..=invite.sequence).contains(&last.sequence)
                || !VALID_SECONDS.contains(&last.dtstamp)
                || last.dtstamp > now
                || matches!(last.partstat, PartStat::Delegated { to } if !valid_mailbox(to))
            {
                return Err(ReplyError::InvalidRoster);
            }
        }
    }
    // One hop only. Both endpoints must already be distinct invitees.
    for row in invite.attendees {
        if let Some(source) = row.delegated_from {
            let parent = lookup(&rows, source).ok_or(ReplyError::InvalidDelegation)?;
            if parent.delegated_from.is_some()
                || source.eq_ignore_ascii_case(invite.organizer)
                || row.mailbox.eq_ignore_ascii_case(invite.organizer)
            {
                return Err(ReplyError::InvalidDelegation);
            }
        }
    }
    Ok(rows)
}

fn authorize<'a>(
    invite: &Invitation<'a>,
    verified_sender: Option<&str>,
    reply: &Reply<'_>,
    now: i64,
) -> Result<(&'a Attendee<'a>, PartStat<'a>), ReplyError> {
    let sender = verified_sender
        .filter(|s| valid_mailbox(s))
        .ok_or(ReplyError::Unauthenticated)?;
    let [claim] = reply.attendees else {
        return Err(ReplyError::ExpectedOneAttendee);
    };
    if reply.from != sender || claim.mailbox != sender || claim.sent_by.is_some_and(|s| s != sender)
    {
        return Err(ReplyError::SenderMismatch);
    }
    if !valid_key(invite.key) {
        return Err(ReplyError::InvalidKey);
    }
    if reply.key != invite.key {
        return Err(ReplyError::KeyMismatch);
    }
    if !valid_mailbox(invite.organizer) || reply.organizer != invite.organizer {
        return Err(ReplyError::OrganizerMismatch);
    }
    if sender.eq_ignore_ascii_case(invite.organizer) {
        return Err(ReplyError::OrganizerAsAttendee);
    }
    // Only roster members may learn cancellation or revision state.
    let rows = roster(invite, now)?;
    let attendee = lookup(&rows, sender).ok_or(ReplyError::NotInvited)?;
    if invite.series_cancelled || invite.instance_cancelled {
        return Err(ReplyError::Cancelled);
    }
    if invite.sequence < 0 || reply.sequence < 0 {
        return Err(ReplyError::InvalidSequence);
    }
    if !VALID_SECONDS.contains(&now)
        || !VALID_SECONDS.contains(&invite.dtstamp)
        || !VALID_SECONDS.contains(&reply.dtstamp)
        || invite.dtstamp > now
        || reply.dtstamp > now
    {
        return Err(ReplyError::InvalidDtstamp);
    }
    if claim.delegated_from != attendee.delegated_from {
        return Err(ReplyError::InvalidDelegation);
    }
    // Only addresses from the trusted snapshot may escape in the update.
    let partstat = match claim.partstat {
        PartStat::Accepted => PartStat::Accepted,
        PartStat::Tentative => PartStat::Tentative,
        PartStat::Declined => PartStat::Declined,
        PartStat::Delegated { to } => {
            let target = lookup(&rows, to).ok_or(ReplyError::InvalidDelegation)?;
            if target.delegated_from != Some(sender) {
                return Err(ReplyError::InvalidDelegation);
            }
            PartStat::Delegated { to: target.mailbox }
        }
    };
    Ok((attendee, partstat))
}

/// Supply the independently authenticated mailbox for this message, or None
/// when verification failed. A From header or SENT-BY alone is never proof.
/// Delegates respond for themselves. A proxy cannot answer for another row.
///
/// A newer timestamp advances the replay state even for unchanged PARTSTAT.
/// Pass the trusted processing time in UTC Unix seconds as the upper bound.
pub fn process_reply<'a>(
    invite: &Invitation<'a>,
    verified_sender: Option<&str>,
    reply: &Reply<'_>,
    now: i64,
) -> Result<Decision<'a>, ReplyError> {
    let (attendee, partstat) = authorize(invite, verified_sender, reply, now)?;

    // An attendee can neither advance SEQUENCE nor answer an older invitation.
    if reply.sequence > invite.sequence {
        return Err(ReplyError::FutureSequence);
    }
    if reply.sequence < invite.sequence || reply.dtstamp < invite.dtstamp {
        return Ok(Decision::Stale);
    }
    if let Some(last) = attendee
        .last_reply
        .filter(|r| r.sequence == invite.sequence)
    {
        if reply.dtstamp < last.dtstamp {
            return Ok(Decision::Stale);
        }
        if reply.dtstamp == last.dtstamp {
            return if partstat == last.partstat {
                Ok(Decision::Duplicate)
            } else {
                Err(ReplyError::ConflictingReply)
            };
        }
    }
    Ok(Decision::Update {
        key: invite.key,
        attendee: attendee.mailbox,
        response: Response {
            sequence: invite.sequence,
            dtstamp: reply.dtstamp,
            partstat,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner@example.test";
    const ALICE: &str = "alice@example.test";
    const BOB: &str = "bob@example.test";
    const OTHER: &str = "other@example.test";
    const KEY: ComponentKey<'static> = ComponentKey {
        calendar_id: 7,
        uid: "Team@example.test",
        recurrence_id: None,
    };
    const ALICE_ROW: Attendee<'static> = Attendee {
        mailbox: ALICE,
        delegated_from: None,
        last_reply: None,
    };
    const BOB_ROW: Attendee<'static> = Attendee {
        mailbox: BOB,
        ..ALICE_ROW
    };
    const INVITE: Invitation<'static> = Invitation {
        key: KEY,
        organizer: OWNER,
        sequence: 2,
        dtstamp: 100,
        series_cancelled: false,
        instance_cancelled: false,
        attendees: &[ALICE_ROW, BOB_ROW],
    };
    const CLAIM: ReplyAttendee<'static> = ReplyAttendee {
        mailbox: ALICE,
        sent_by: None,
        delegated_from: None,
        partstat: PartStat::Accepted,
    };
    const REPLY: Reply<'static> = Reply {
        key: KEY,
        organizer: OWNER,
        from: ALICE,
        sequence: 2,
        dtstamp: 120,
        attendees: &[CLAIM],
    };
    const LAST: Response<'static> = Response {
        sequence: 2,
        dtstamp: 120,
        partstat: PartStat::Accepted,
    };

    fn check<'a>(invite: &Invitation<'a>, reply: &Reply<'_>) -> Result<Decision<'a>, ReplyError> {
        process_reply(invite, Some(ALICE), reply, 200)
    }

    #[test]
    fn updates_only_the_sender_even_when_another_reply_is_newer() {
        let invite = Invitation {
            attendees: &[
                Attendee {
                    last_reply: Some(Response {
                        dtstamp: 150,
                        ..LAST
                    }),
                    ..BOB_ROW
                },
                ALICE_ROW,
            ],
            ..INVITE
        };
        for partstat in [PartStat::Accepted, PartStat::Tentative, PartStat::Declined] {
            let reply = Reply {
                attendees: &[ReplyAttendee { partstat, ..CLAIM }],
                ..REPLY
            };
            assert_eq!(
                check(&invite, &reply),
                Ok(Decision::Update {
                    key: KEY,
                    attendee: ALICE,
                    response: Response { partstat, ..LAST },
                })
            );
        }
    }

    #[test]
    fn claims_cannot_replace_authentication_or_select_another_invitee() {
        for sender in [
            None,
            Some(""),
            Some("alice@example.test\r"),
            Some("mailto:alice@example.test"),
        ] {
            assert_eq!(
                process_reply(&INVITE, sender, &REPLY, 200),
                Err(ReplyError::Unauthenticated)
            );
        }
        for sender in [BOB, OWNER, "ALICE@example.test"] {
            assert_eq!(
                process_reply(&INVITE, Some(sender), &REPLY, 200),
                Err(ReplyError::SenderMismatch)
            );
        }
        let forged = Reply { from: BOB, ..REPLY };
        assert_eq!(check(&INVITE, &forged), Err(ReplyError::SenderMismatch));
        for claim in [
            ReplyAttendee {
                mailbox: BOB,
                ..CLAIM
            },
            ReplyAttendee {
                sent_by: Some(BOB),
                ..CLAIM
            },
            ReplyAttendee {
                mailbox: BOB,
                sent_by: Some(ALICE),
                ..CLAIM
            },
        ] {
            let reply = Reply {
                attendees: &[claim],
                sequence: 1,
                ..REPLY
            };
            assert_eq!(check(&INVITE, &reply), Err(ReplyError::SenderMismatch));
        }
        let unknown = Reply {
            from: OTHER,
            attendees: &[ReplyAttendee {
                mailbox: OTHER,
                ..CLAIM
            }],
            ..REPLY
        };
        assert_eq!(
            process_reply(&INVITE, Some(OTHER), &unknown, 200),
            Err(ReplyError::NotInvited)
        );
    }

    #[test]
    fn authenticated_non_attendee_cannot_learn_cancellation_or_revision_state() {
        let invite = Invitation {
            attendees: &[BOB_ROW],
            ..INVITE
        };
        for cancelled in [
            Invitation {
                series_cancelled: true,
                ..invite
            },
            Invitation {
                instance_cancelled: true,
                ..invite
            },
        ] {
            assert_eq!(check(&cancelled, &REPLY), Err(ReplyError::NotInvited));
        }
        let invalid = Reply {
            sequence: -1,
            ..REPLY
        };
        assert_eq!(check(&invite, &invalid), Err(ReplyError::NotInvited));
    }

    #[test]
    fn ambiguous_attendees_never_select_the_first_row() {
        let bob = ReplyAttendee {
            mailbox: BOB,
            ..CLAIM
        };
        for attendees in [&[][..], &[CLAIM, CLAIM], &[CLAIM, bob], &[bob, CLAIM]] {
            let reply = Reply { attendees, ..REPLY };
            assert_eq!(check(&INVITE, &reply), Err(ReplyError::ExpectedOneAttendee));
        }
        for mailbox in [
            ALICE,
            "ALICE@example.test",
            "a..b@example.test",
            "a@-b",
            "a@b@c",
        ] {
            let invite = Invitation {
                attendees: &[ALICE_ROW, Attendee { mailbox, ..BOB_ROW }],
                ..INVITE
            };
            assert_eq!(check(&invite, &REPLY), Err(ReplyError::InvalidRoster));
        }
    }

    #[test]
    fn organizer_is_immutable_and_cannot_reply_even_if_listed() {
        let forged = Reply {
            organizer: ALICE,
            ..REPLY
        };
        assert_eq!(check(&INVITE, &forged), Err(ReplyError::OrganizerMismatch));
        let invite = Invitation {
            organizer: ALICE,
            ..INVITE
        };
        assert_eq!(
            check(&invite, &forged),
            Err(ReplyError::OrganizerAsAttendee)
        );
    }

    #[test]
    fn delegation_confers_no_proxy_or_invitation_rights() {
        let invite = Invitation {
            attendees: &[
                ALICE_ROW,
                Attendee {
                    delegated_from: Some(ALICE),
                    ..BOB_ROW
                },
            ],
            ..INVITE
        };
        let delegated = PartStat::Delegated { to: BOB };
        let forward = Reply {
            attendees: &[ReplyAttendee {
                partstat: delegated,
                ..CLAIM
            }],
            ..REPLY
        };
        assert_eq!(check(&INVITE, &forward), Err(ReplyError::InvalidDelegation));
        assert_eq!(
            check(&invite, &forward),
            Ok(Decision::Update {
                key: KEY,
                attendee: ALICE,
                response: Response {
                    partstat: delegated,
                    ..LAST
                }
            })
        );
        let bob = Reply {
            from: BOB,
            attendees: &[ReplyAttendee {
                mailbox: BOB,
                delegated_from: Some(ALICE),
                ..CLAIM
            }],
            ..REPLY
        };
        assert_eq!(
            process_reply(&invite, Some(BOB), &bob, 200),
            Ok(Decision::Update {
                key: KEY,
                attendee: BOB,
                response: LAST
            })
        );
        assert_eq!(
            process_reply(&INVITE, Some(BOB), &bob, 200),
            Err(ReplyError::InvalidDelegation)
        );
        assert_eq!(
            process_reply(&invite, Some(BOB), &REPLY, 200),
            Err(ReplyError::SenderMismatch)
        );
        for to in [OTHER, ALICE, OWNER] {
            let reply = Reply {
                attendees: &[ReplyAttendee {
                    partstat: PartStat::Delegated { to },
                    ..CLAIM
                }],
                ..REPLY
            };
            assert_eq!(check(&invite, &reply), Err(ReplyError::InvalidDelegation));
        }
    }

    #[test]
    fn reject_self_missing_cyclic_and_chained_delegations() {
        let delegate = Attendee {
            delegated_from: Some(ALICE),
            ..BOB_ROW
        };
        for source in [ALICE, OTHER, BOB] {
            let invite = Invitation {
                attendees: &[
                    Attendee {
                        delegated_from: Some(source),
                        ..ALICE_ROW
                    },
                    delegate,
                ],
                ..INVITE
            };
            assert_eq!(check(&invite, &REPLY), Err(ReplyError::InvalidDelegation));
        }
        let invite = Invitation {
            attendees: &[
                ALICE_ROW,
                delegate,
                Attendee {
                    mailbox: OTHER,
                    delegated_from: Some(BOB),
                    last_reply: None,
                },
            ],
            ..INVITE
        };
        assert_eq!(check(&invite, &REPLY), Err(ReplyError::InvalidDelegation));
    }

    #[test]
    fn sequence_must_match_even_with_a_newer_timestamp() {
        for sequence in [0, 1] {
            assert_eq!(
                check(
                    &INVITE,
                    &Reply {
                        sequence,
                        dtstamp: 200,
                        ..REPLY
                    }
                ),
                Ok(Decision::Stale)
            );
        }
        for sequence in [3, i32::MAX] {
            assert_eq!(
                check(&INVITE, &Reply { sequence, ..REPLY }),
                Err(ReplyError::FutureSequence)
            );
        }
        let invite = Invitation {
            attendees: &[Attendee {
                last_reply: Some(Response {
                    sequence: 1,
                    dtstamp: 180,
                    ..LAST
                }),
                ..ALICE_ROW
            }],
            ..INVITE
        };
        assert_eq!(
            check(&invite, &REPLY),
            Ok(Decision::Update {
                key: KEY,
                attendee: ALICE,
                response: LAST
            })
        );
    }

    #[test]
    fn replay_ties_and_newer_identical_status_preserve_order() {
        let invite = Invitation {
            attendees: &[Attendee {
                last_reply: Some(LAST),
                ..ALICE_ROW
            }],
            ..INVITE
        };
        assert_eq!(check(&invite, &REPLY), Ok(Decision::Duplicate));
        let changed = Reply {
            attendees: &[ReplyAttendee {
                partstat: PartStat::Declined,
                ..CLAIM
            }],
            ..REPLY
        };
        assert_eq!(check(&invite, &changed), Err(ReplyError::ConflictingReply));
        assert_eq!(
            check(
                &invite,
                &Reply {
                    dtstamp: 119,
                    ..changed
                }
            ),
            Ok(Decision::Stale)
        );
        for reply in [REPLY, changed] {
            let newer = Reply {
                dtstamp: 121,
                ..reply
            };
            assert!(matches!(
                check(&invite, &newer),
                Ok(Decision::Update {
                    response: Response { dtstamp: 121, .. },
                    ..
                })
            ));
        }
        assert_eq!(
            check(
                &INVITE,
                &Reply {
                    dtstamp: 99,
                    ..REPLY
                }
            ),
            Ok(Decision::Stale)
        );
    }

    #[test]
    fn exact_component_only_and_never_revive_a_cancelled_series() {
        let key = ComponentKey {
            recurrence_id: Some(RecurrenceId::Date(0)),
            ..KEY
        };
        let invite = Invitation { key, ..INVITE };
        let reply = Reply { key, ..REPLY };
        assert_eq!(
            check(&invite, &reply),
            Ok(Decision::Update {
                key,
                attendee: ALICE,
                response: LAST
            })
        );
        for other in [
            KEY,
            ComponentKey {
                calendar_id: 8,
                ..key
            },
            ComponentKey {
                uid: "team@example.test",
                ..key
            },
            ComponentKey {
                recurrence_id: Some(RecurrenceId::DateTime(0)),
                ..key
            },
        ] {
            assert_eq!(
                check(
                    &invite,
                    &Reply {
                        key: other,
                        ..reply
                    }
                ),
                Err(ReplyError::KeyMismatch)
            );
        }
        for cancelled in [
            Invitation {
                series_cancelled: true,
                ..invite
            },
            Invitation {
                instance_cancelled: true,
                ..invite
            },
        ] {
            assert_eq!(check(&cancelled, &reply), Err(ReplyError::Cancelled));
        }
        let master = Invitation {
            series_cancelled: true,
            ..INVITE
        };
        assert_eq!(check(&master, &REPLY), Err(ReplyError::Cancelled));
    }

    #[test]
    fn invalid_or_future_revisions_do_not_poison_replay_state() {
        for dtstamp in [i64::MIN, i64::MAX, 201] {
            assert_eq!(
                check(&INVITE, &Reply { dtstamp, ..REPLY }),
                Err(ReplyError::InvalidDtstamp)
            );
            assert_eq!(
                check(&Invitation { dtstamp, ..INVITE }, &REPLY),
                Err(ReplyError::InvalidDtstamp)
            );
        }
        assert_eq!(
            check(
                &INVITE,
                &Reply {
                    sequence: -1,
                    ..REPLY
                }
            ),
            Err(ReplyError::InvalidSequence)
        );
        for last in [
            Response {
                sequence: 3,
                ..LAST
            },
            Response {
                dtstamp: i64::MIN,
                ..LAST
            },
        ] {
            let invite = Invitation {
                attendees: &[Attendee {
                    last_reply: Some(last),
                    ..ALICE_ROW
                }],
                ..INVITE
            };
            assert_eq!(check(&invite, &REPLY), Err(ReplyError::InvalidRoster));
        }
    }

    #[test]
    fn invalid_keys_and_oversized_inputs_fail_closed() {
        let long_uid = "x".repeat(MAX_UID_BYTES + 1);
        for key in [
            ComponentKey {
                calendar_id: 0,
                ..KEY
            },
            ComponentKey {
                uid: &long_uid,
                ..KEY
            },
            ComponentKey { uid: "x\ny", ..KEY },
            ComponentKey {
                recurrence_id: Some(RecurrenceId::Date(1)),
                ..KEY
            },
            ComponentKey {
                recurrence_id: Some(RecurrenceId::DateTime(i64::MAX)),
                ..KEY
            },
        ] {
            assert_eq!(
                check(&Invitation { key, ..INVITE }, &Reply { key, ..REPLY }),
                Err(ReplyError::InvalidKey)
            );
        }
        let oversized = "a".repeat(MAX_ORGANIZER_BYTES + 1);
        assert_eq!(
            process_reply(&INVITE, Some(&oversized), &REPLY, 200),
            Err(ReplyError::Unauthenticated)
        );
    }

    #[test]
    fn roster_limit_counts_distinct_valid_invitees() {
        let addresses: Vec<_> = (0..MAX_ATTENDEES)
            .map(|n| format!("guest{n}@example.test"))
            .collect();
        let mut attendees = vec![ALICE_ROW];
        for mailbox in &addresses {
            attendees.push(Attendee {
                mailbox,
                ..ALICE_ROW
            });
        }
        let oversized = Invitation {
            attendees: &attendees,
            ..INVITE
        };
        assert_eq!(check(&oversized, &REPLY), Err(ReplyError::InvalidRoster));
        attendees.pop();
        let full = Invitation {
            attendees: &attendees,
            ..INVITE
        };
        assert!(matches!(check(&full, &REPLY), Ok(Decision::Update { .. })));
    }
}
