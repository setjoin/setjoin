//! Read-only preflight for a direct RSVP to one stored invitation. Resolve
//! the caller independently of the request. The writer must recheck the scope,
//! invitation and prior response atomically with the attendee update.
#![forbid(unsafe_code)]

pub const MAX_COMMENT_BYTES: usize = 4_096;
// UTC Unix seconds through the end of calendar year 9999.
const UTC_SECONDS: std::ops::RangeInclusive<i64> = 0..=253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventScope {
    pub tenant_id: i64,
    pub event_id: i64,
}

#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub tenant_id: i64,
    pub verified_mailbox: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventState {
    Active,
    Cancelled,
    Deleted,
}

/// The organizer's SEQUENCE and the UTC DTSTAMP of this invitation or reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub sequence: i32,
    pub dtstamp: i64,
}

/// Trusted event and its unique matching attendee row. Include cancellation
/// or deletion of the parent series when resolving an occurrence.
#[derive(Clone, Copy)]
pub struct Invitation<'a> {
    pub scope: EventScope,
    pub state: EventState,
    pub revision: Revision,
    pub allow_propose_new_time: bool,
    pub attendee: &'a str,
    /// For this attendee and event only. None means known absence.
    pub last_response: Option<Revision>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Accept,
    Tentative,
    Decline,
    ProposeNewTime { start_utc: i64, end_utc: i64 },
}

/// Untrusted fields from a single decoded response.
#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub scope: EventScope,
    pub attendee: &'a str,
    pub revision: Revision,
    pub action: Action,
    pub comment: Option<&'a str>,
}

/// No mailbox, free text or parser diagnostics may escape in a refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Unauthorized,
    InactiveEvent,
    InvalidSequence,
    InvalidTimestamp,
    Replay,
    ProposalForbidden,
    InvalidProposal,
    InvalidComment,
}

// Bare ASCII dot-atoms and DNS names only. Check labels before URL parsing
// can normalize escapes, and reject all IP spellings and invalid A-labels.
fn valid_mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && setjoin_http_wire::input::domain(domain).is_ok()
        && matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
}

fn valid_comment(text: &str) -> bool {
    text.len() <= MAX_COMMENT_BYTES
        && !text.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                        | '\u{e0000}'..='\u{e007f}'
                )
        })
}

fn check_revision(invite: &Invitation<'_>, reply: Revision, now: i64) -> Result<(), Denial> {
    use Denial::*;
    let current = invite.revision;
    if current.sequence < 0 || reply.sequence != current.sequence {
        return Err(InvalidSequence);
    }
    if !UTC_SECONDS.contains(&now)
        || !(0..=now).contains(&current.dtstamp)
        || !(current.dtstamp..=now).contains(&reply.dtstamp)
    {
        return Err(InvalidTimestamp);
    }
    if let Some(last) = invite.last_response {
        if !(0..=current.sequence).contains(&last.sequence) {
            return Err(InvalidSequence);
        }
        if !(0..=now).contains(&last.dtstamp)
            || (last.sequence == current.sequence && last.dtstamp < current.dtstamp)
        {
            return Err(InvalidTimestamp);
        }
        // SEQUENCE belongs to the organizer. A change of mind on the same
        // revision must advance this attendee's DTSTAMP strictly.
        if last.sequence == current.sequence && reply.dtstamp <= last.dtstamp {
            return Err(Replay);
        }
    }
    Ok(())
}

/// Pass no invitation for a missing, ambiguous or incomplete lookup. On
/// success target only the stored attendee. All times are UTC Unix seconds.
pub fn authorize(
    caller: &Caller<'_>,
    invitation: Option<&Invitation<'_>>,
    response: &Response<'_>,
    now: i64,
) -> Result<(), Denial> {
    use Denial::*;
    let scope = response.scope;
    if scope.tenant_id <= 0 || scope.event_id <= 0 || scope.tenant_id != caller.tenant_id {
        return Err(InvalidScope);
    }
    let invite = invitation.ok_or(Unauthorized)?;
    if invite.scope != scope {
        return Err(InvalidScope);
    }
    // ASCII case folding covers the local-part too. Equality to the validated
    // mailbox bounds and validates both other spellings without copying them.
    let actor = caller.verified_mailbox;
    if !valid_mailbox(actor)
        || !actor.eq_ignore_ascii_case(response.attendee)
        || !actor.eq_ignore_ascii_case(invite.attendee)
    {
        return Err(Unauthorized);
    }
    if invite.state != EventState::Active {
        return Err(InactiveEvent);
    }
    check_revision(invite, response.revision, now)?;
    if let Action::ProposeNewTime { start_utc, end_utc } = response.action {
        if !invite.allow_propose_new_time {
            return Err(ProposalForbidden);
        }
        if !UTC_SECONDS.contains(&start_utc)
            || !UTC_SECONDS.contains(&end_utc)
            || start_utc >= end_utc
        {
            return Err(InvalidProposal);
        }
    }
    if response.comment.is_some_and(|text| !valid_comment(text)) {
        return Err(InvalidComment);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SCOPE: EventScope = EventScope {
        tenant_id: 1,
        event_id: 2,
    };
    const CALLER: Caller<'static> = Caller {
        tenant_id: 1,
        verified_mailbox: "Guest+Team@EXAMPLE.test",
    };
    const INVITE: Invitation<'static> = Invitation {
        scope: SCOPE,
        state: EventState::Active,
        revision: Revision {
            sequence: 3,
            dtstamp: 10,
        },
        allow_propose_new_time: false,
        attendee: "guest+team@example.test",
        last_response: None,
    };
    const REPLY: Response<'static> = Response {
        scope: SCOPE,
        attendee: "GUEST+team@Example.Test",
        revision: Revision {
            sequence: 3,
            dtstamp: 20,
        },
        action: Action::Accept,
        comment: Some("Private note\tone\r\ntwo"),
    };

    fn check(invite: Invitation<'_>, response: Response<'_>) -> Result<(), Denial> {
        authorize(&CALLER, Some(&invite), &response, 30)
    }

    #[test]
    fn direct_responses_fold_ascii_case_and_allow_multiline_comments() {
        for action in [Action::Accept, Action::Tentative, Action::Decline] {
            assert_eq!(check(INVITE, Response { action, ..REPLY }), Ok(()));
        }
    }

    #[test]
    fn valid_ascii_idn_labels_and_a_missing_comment_are_allowed() {
        let caller = Caller {
            verified_mailbox: "Guest@XN--BCHER-KVA.test",
            ..CALLER
        };
        let attendee = "guest@xn--bcher-kva.test";
        let invite = Invitation { attendee, ..INVITE };
        let reply = Response {
            attendee,
            comment: None,
            ..REPLY
        };
        assert_eq!(authorize(&caller, Some(&invite), &reply, 30), Ok(()));
    }

    #[test]
    fn scope_requires_positive_ids_and_independent_tenant_authority() {
        for scope in [
            EventScope {
                tenant_id: 2,
                ..SCOPE
            },
            EventScope {
                event_id: 3,
                ..SCOPE
            },
        ] {
            assert_eq!(
                check(INVITE, Response { scope, ..REPLY }),
                Err(InvalidScope)
            );
            assert_eq!(
                check(Invitation { scope, ..INVITE }, REPLY),
                Err(InvalidScope)
            );
        }
        for id in [0, -1] {
            let scope = EventScope {
                event_id: id,
                ..SCOPE
            };
            assert_eq!(
                check(Invitation { scope, ..INVITE }, Response { scope, ..REPLY }),
                Err(InvalidScope)
            );
            let scope = EventScope {
                tenant_id: id,
                ..SCOPE
            };
            assert_eq!(
                authorize(
                    &Caller {
                        tenant_id: id,
                        ..CALLER
                    },
                    Some(&Invitation { scope, ..INVITE }),
                    &Response { scope, ..REPLY },
                    30
                ),
                Err(InvalidScope)
            );
        }
        let foreign = Caller {
            tenant_id: 2,
            ..CALLER
        };
        assert_eq!(
            authorize(&foreign, Some(&INVITE), &REPLY, 30),
            Err(InvalidScope)
        );
    }

    #[test]
    fn caller_claim_and_stored_attendee_must_all_match_before_disclosing_state() {
        assert_eq!(authorize(&CALLER, None, &REPLY, 30), Err(Unauthorized));
        for attendee in [
            "guest@example.test",
            "guest+team@other.test",
            "other@example.test",
        ] {
            let forged = Response { attendee, ..REPLY };
            let other = Invitation {
                attendee,
                state: EventState::Cancelled,
                ..INVITE
            };
            assert_eq!(check(INVITE, forged), Err(Unauthorized));
            assert_eq!(check(other, REPLY), Err(Unauthorized));
            assert_eq!(check(other, forged), Err(Unauthorized));
        }
    }

    #[test]
    fn even_identical_malformed_mailboxes_are_refused() {
        let oversized = format!("{}@example.test", "x".repeat(65));
        for attendee in [
            "",
            &oversized,
            "a..b@example.test",
            "a@@example.test",
            " a@example.test",
            "a\t@example.test",
            "a@example.test\r\n",
            "a\u{200b}@example.test",
            "a@%65xample.test",
            "a@0x7f.0.0.1",
            "a@0x7f000001",
            "a@127.1",
            "a@xn--a.test",
            "a@bad-.test",
        ] {
            let caller = Caller {
                verified_mailbox: attendee,
                ..CALLER
            };
            let invite = Invitation { attendee, ..INVITE };
            let reply = Response { attendee, ..REPLY };
            assert_eq!(
                authorize(&caller, Some(&invite), &reply, 30),
                Err(Unauthorized)
            );
        }
    }

    #[test]
    fn inactive_events_never_accept_responses() {
        for state in [EventState::Cancelled, EventState::Deleted] {
            assert_eq!(
                check(Invitation { state, ..INVITE }, REPLY),
                Err(InactiveEvent)
            );
        }
    }

    #[test]
    fn sequence_must_echo_the_current_nonnegative_revision() {
        for sequence in [-1, 2, 4, i32::MAX] {
            let revision = Revision {
                sequence,
                dtstamp: 30,
            };
            assert_eq!(
                check(INVITE, Response { revision, ..REPLY }),
                Err(InvalidSequence)
            );
        }
        for sequence in [-1, 0, i32::MAX] {
            let revision = Revision {
                sequence,
                dtstamp: 0,
            };
            let invite = Invitation { revision, ..INVITE };
            let response = Response { revision, ..REPLY };
            let expected = if sequence < 0 {
                Err(InvalidSequence)
            } else {
                Ok(())
            };
            assert_eq!(authorize(&CALLER, Some(&invite), &response, 0), expected);
        }
    }

    #[test]
    fn only_a_newer_reply_can_change_the_response_on_the_same_revision() {
        let prior = REPLY.revision;
        let invite = Invitation {
            last_response: Some(prior),
            ..INVITE
        };
        for dtstamp in [19, 20] {
            let revision = Revision { dtstamp, ..prior };
            assert_eq!(check(invite, Response { revision, ..REPLY }), Err(Replay));
        }
        let revision = Revision {
            dtstamp: 21,
            ..prior
        };
        assert_eq!(
            check(
                invite,
                Response {
                    revision,
                    action: Action::Decline,
                    ..REPLY
                }
            ),
            Ok(())
        );
        for sequence in [-1, 2, 4] {
            let last_response = Some(Revision { sequence, ..prior });
            let expected = if sequence == 2 {
                Ok(())
            } else {
                Err(InvalidSequence)
            };
            assert_eq!(
                check(
                    Invitation {
                        last_response,
                        ..INVITE
                    },
                    REPLY
                ),
                expected
            );
        }
    }

    #[test]
    fn clocks_and_history_must_be_consistent() {
        for now in [-1, 19, i64::MAX] {
            assert_eq!(
                authorize(&CALLER, Some(&INVITE), &REPLY, now),
                Err(InvalidTimestamp)
            );
        }
        for dtstamp in [-1, 9, 31, i64::MAX] {
            let revision = Revision {
                dtstamp,
                ..REPLY.revision
            };
            assert_eq!(
                check(INVITE, Response { revision, ..REPLY }),
                Err(InvalidTimestamp)
            );
            let invite = Invitation {
                last_response: Some(revision),
                ..INVITE
            };
            assert_eq!(check(invite, REPLY), Err(InvalidTimestamp));
        }
        for dtstamp in [-1, 21, 31] {
            let revision = Revision {
                dtstamp,
                ..INVITE.revision
            };
            assert_eq!(
                check(Invitation { revision, ..INVITE }, REPLY),
                Err(InvalidTimestamp)
            );
        }
    }

    #[test]
    fn proposals_require_permission_and_a_valid_increasing_window() {
        let proposal = |start_utc, end_utc| Response {
            action: Action::ProposeNewTime { start_utc, end_utc },
            ..REPLY
        };
        assert_eq!(check(INVITE, proposal(40, 50)), Err(ProposalForbidden));
        let invite = Invitation {
            allow_propose_new_time: true,
            ..INVITE
        };
        assert_eq!(check(invite, proposal(40, 50)), Ok(()));
        for (start, end) in [(-1, 1), (40, -1), (40, 40), (50, 40), (40, i64::MAX)] {
            assert_eq!(check(invite, proposal(start, end)), Err(InvalidProposal));
        }
    }

    #[test]
    fn comment_limits_are_in_bytes_and_errors_contain_no_input() {
        let mut text = "é".repeat(MAX_COMMENT_BYTES / 2);
        let with_comment = |comment: &str| {
            check(
                INVITE,
                Response {
                    comment: Some(comment),
                    ..REPLY
                },
            )
        };
        assert_eq!(with_comment(&text), Ok(()));
        text.push('x');
        assert_eq!(with_comment(&text), Err(InvalidComment));
        for comment in [
            "private\0",
            "private\u{202e}",
            "private\u{034f}",
            "private\u{e0061}",
        ] {
            let result = with_comment(comment);
            assert_eq!(result, Err(InvalidComment));
            assert_eq!(format!("{result:?}"), "Err(InvalidComment)");
        }
        let forged = Response {
            attendee: "other@example.test",
            ..REPLY
        };
        assert_eq!(format!("{:?}", check(INVITE, forged)), "Err(Unauthorized)");
    }
}
