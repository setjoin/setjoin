//! G16 (#1188). Additional SP-C checks over one committed artifact snapshot.
//! Resolve the target, current meeting authority, complete roster and server
//! time independently. Serialize checks with changes and repeat before each
//! capture or delivery. Existing recording and caption gates still apply.
//! No media, external delivery, investigation authority or state changes here.
#![forbid(unsafe_code)]

use super::artifact_authz::{self, Action, Artifact, Grant, Role, Scope, Session, SessionState};
use super::live_caption_policy::LegalHold;
use super::recording_consent_gate::{Round, MAX_PARTICIPANTS};

/// Generations are never reused within an artifact kind and room.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub round: Round,
    pub artifact: Artifact,
}

impl Item {
    fn contains(self, principal: Scope) -> bool {
        let room = self.round.scope;
        principal.tenant_id == room.tenant_id
            && principal.meeting_id == room.meeting_id
            && principal.principal_id > 0
    }
}

/// A disclosed upper bound on access. A recipient still needs a live grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recipient {
    pub scope: Scope,
    pub action: Action,
}

#[derive(Clone, Copy)]
pub struct Terms<'a> {
    pub item: Item,
    pub expires_at_secs: i64,
    pub audience: &'a [Recipient],
}

impl Terms<'_> {
    // Compare only against the already bounded, validated current terms.
    fn matches(self, current: Self) -> bool {
        self.item == current.item
            && self.expires_at_secs == current.expires_at_secs
            && self.audience.len() == current.audience.len()
            && self.audience == current.audience
    }
}

#[derive(Clone, Copy)]
pub enum Consent<'a> {
    Missing,
    Declined,
    Withdrawn,
    Granted { subject: Scope, terms: Terms<'a> },
}

/// Join each required participant to their own current decision, retaining
/// missing rows. Use the original subjects for later archive delivery.
#[derive(Clone, Copy)]
pub struct Participant<'a> {
    pub scope: Scope,
    pub role: Role,
    pub consent: Consent<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capture {
    Unknown,
    Active,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Revoke,
    Expire,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    pub item: Item,
    pub change: Change,
    pub id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    Open,
    Pending(Change),
    Held(Change),
    Confirmed(Change),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Participant(Action),
    Investigation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidTime,
    InvalidRoster,
    InvalidAudience,
    InvalidOperation,
    ApprovalRequired,
    ConsentRequired,
    Forbidden,
    Inactive(Progress),
    HoldUnresolved,
    Access(artifact_authz::Denial),
}

/// Participant-facing facts only. Capture is observed independently of
/// permission, including while a stop is outstanding.
pub struct Notice<'a> {
    pub item: Item,
    pub capture: Capture,
    /// Disclose the proposed audience even before participants consent.
    pub audience: &'a [Recipient],
    /// A policy block applies to everyone, including otherwise valid grants.
    pub delivery_blocked: bool,
    pub expires_at_secs: i64,
    pub progress: Progress,
}

pub struct Snapshot<'a> {
    pub terms: Terms<'a>,
    /// Only current, explicit SP-C approval from the responsible authority.
    pub sp_c: Option<Terms<'a>>,
    pub participants: &'a [Participant<'a>],
    pub capture: Capture,
    pub hold: LegalHold,
    pub requested: Option<Operation>,
    /// Committed acknowledgement of all required effects. A timeout, failed
    /// attempt or accepted request supplies no confirmation.
    pub confirmed: Option<Operation>,
}

impl<'a> Snapshot<'a> {
    fn validate(&self, target: Item, now_secs: i64) -> Result<(), Denial> {
        let room = target.round.scope;
        if target != self.terms.item
            || room.tenant_id <= 0
            || room.meeting_id <= 0
            || room.room == 0
            || target.round.generation == 0
        {
            return Err(Denial::InvalidScope);
        }
        if now_secs <= 0 || self.terms.expires_at_secs <= 0 {
            return Err(Denial::InvalidTime);
        }
        let audience = self.terms.audience;
        if !(1..=MAX_PARTICIPANTS).contains(&audience.len()) {
            return Err(Denial::InvalidAudience);
        }
        for (index, recipient) in audience.iter().enumerate() {
            if !target.contains(recipient.scope)
                || audience.iter().take(index).any(|prior| prior == recipient)
                || !matches!(
                    (target.artifact, recipient.action),
                    (_, Action::View)
                        | (Artifact::Recording, Action::Download)
                        | (Artifact::Transcript, Action::Export)
                )
            {
                return Err(Denial::InvalidAudience);
            }
        }
        if !(1..=MAX_PARTICIPANTS).contains(&self.participants.len()) {
            return Err(Denial::InvalidRoster);
        }
        for (index, person) in self.participants.iter().enumerate() {
            if !target.contains(person.scope)
                || self
                    .participants
                    .iter()
                    .take(index)
                    .any(|prior| prior.scope == person.scope)
            {
                return Err(Denial::InvalidRoster);
            }
        }
        Ok(())
    }

    /// Expiry cuts off access at the deadline even before cleanup is queued.
    /// Preservation blocks disposal, never access revocation.
    pub fn progress(&self, target: Item, now_secs: i64) -> Result<Progress, Denial> {
        self.validate(target, now_secs)?;
        let expired = now_secs >= self.terms.expires_at_secs;
        if self.confirmed.is_some() && self.confirmed != self.requested {
            return Err(Denial::InvalidOperation);
        }
        let change = match self.requested {
            Some(op) => {
                if op.item != target || op.id == 0 || (op.change == Change::Expire && !expired) {
                    return Err(Denial::InvalidOperation);
                }
                op.change
            }
            None if expired => Change::Expire,
            None => return Ok(Progress::Open),
        };
        if change != Change::Revoke {
            match self.hold {
                LegalHold::Active => return Ok(Progress::Held(change)),
                LegalHold::Unknown => return Ok(Progress::Pending(change)),
                LegalHold::Clear => {}
            }
        }
        if self.confirmed.is_some() && self.capture == Capture::Stopped {
            Ok(Progress::Confirmed(change))
        } else {
            Ok(Progress::Pending(change))
        }
    }

    pub fn notice(
        &self,
        target: Item,
        viewer: &Session,
        now_secs: i64,
    ) -> Result<Notice<'a>, Denial> {
        let progress = self.progress(target, now_secs)?;
        if viewer.state != SessionState::Active
            || matches!(viewer.role, Role::Guest | Role::External)
            || !self
                .participants
                .iter()
                .any(|p| p.scope == viewer.scope && p.role == viewer.role)
        {
            return Err(Denial::Forbidden);
        }
        Ok(Notice {
            item: target,
            capture: self.capture,
            audience: self.terms.audience,
            delivery_blocked: self.check_release(progress).is_err(),
            expires_at_secs: self.terms.expires_at_secs,
            progress,
        })
    }

    // Only evaluate terms after progress has validated the snapshot and bounds.
    fn check_use(&self, progress: Progress) -> Result<(), Denial> {
        if progress != Progress::Open {
            return Err(Denial::Inactive(progress));
        }
        if self.hold != LegalHold::Clear {
            return Err(Denial::HoldUnresolved);
        }
        if self.capture == Capture::Unknown {
            return Err(Denial::Forbidden);
        }
        if !self
            .sp_c
            .is_some_and(|approval| approval.matches(self.terms))
        {
            return Err(Denial::ApprovalRequired);
        }
        for participant in self.participants {
            if matches!(participant.role, Role::Guest | Role::External) {
                return Err(Denial::Forbidden);
            }
            if !matches!(participant.consent, Consent::Granted { subject, terms }
                if subject == participant.scope && terms.matches(self.terms))
            {
                return Err(Denial::ConsentRequired);
            }
        }
        Ok(())
    }

    /// Additional precondition for the existing live media gates. This does
    /// not assert that the sidecar has started or issue a grant to an actor.
    pub fn check_capture(&self, target: Item, now_secs: i64) -> Result<(), Denial> {
        self.check_use(self.progress(target, now_secs)?)
    }

    fn check_release(&self, progress: Progress) -> Result<(), Denial> {
        self.check_use(progress)?;
        if self.terms.item.artifact == Artifact::LiveCaptions && self.capture != Capture::Active {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Only the named recipient's exact participant operation is in scope.
    /// Investigations require separate authority outside the meeting.
    pub fn check_delivery(
        &self,
        target: Item,
        session: &Session,
        grant: &Grant,
        purpose: Purpose,
        now_secs: i64,
    ) -> Result<(), Denial> {
        let Purpose::Participant(action) = purpose else {
            return Err(Denial::Forbidden);
        };
        self.check_release(self.progress(target, now_secs)?)?;
        let recipient = Recipient {
            scope: session.scope,
            action,
        };
        if !self.terms.audience.contains(&recipient) {
            return Err(Denial::Forbidden);
        }
        session
            .authorize(grant, target.artifact, action)
            .map_err(Denial::Access)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact_authz::{Action::*, Artifact::*, Permissions};
    use crate::recording_consent_gate::Scope as Room;

    const HOST: Scope = Scope {
        tenant_id: 1,
        meeting_id: 2,
        principal_id: 3,
    };
    const MEMBER: Scope = Scope {
        principal_id: 4,
        ..HOST
    };
    const ROUND: Round = Round {
        scope: Room {
            tenant_id: 1,
            meeting_id: 2,
            room: 5,
        },
        generation: 6,
    };
    const RECORDING: Item = Item {
        round: ROUND,
        artifact: Recording,
    };
    const TERMS: Terms<'static> = Terms {
        item: RECORDING,
        expires_at_secs: 100,
        audience: &[Recipient {
            scope: HOST,
            action: Download,
        }],
    };

    fn roster(terms: Terms<'_>) -> [Participant<'_>; 2] {
        [(HOST, Role::Host), (MEMBER, Role::Attendee)].map(|(scope, role)| Participant {
            scope,
            role,
            consent: Consent::Granted {
                subject: scope,
                terms,
            },
        })
    }

    fn snapshot<'a>(terms: Terms<'a>, participants: &'a [Participant<'a>]) -> Snapshot<'a> {
        Snapshot {
            terms,
            sp_c: Some(terms),
            participants,
            capture: Capture::Active,
            hold: LegalHold::Clear,
            requested: None,
            confirmed: None,
        }
    }

    fn session(scope: Scope, role: Role) -> Session {
        Session {
            scope,
            role,
            state: SessionState::Active,
            tenant_recording_consent: true,
            live_participant: true,
        }
    }

    fn grant() -> Grant {
        Grant {
            scope: HOST,
            permissions: Permissions {
                recording_view: true,
                recording_download: true,
                transcript_view: true,
                transcript_export: true,
                live_captions_view: true,
            },
        }
    }

    fn deliver(s: &Snapshot<'_>, action: Action, now: i64) -> Result<(), Denial> {
        s.check_delivery(
            s.terms.item,
            &session(HOST, Role::Host),
            &grant(),
            Purpose::Participant(action),
            now,
        )
    }

    #[test]
    fn every_kind_requires_its_own_approval_and_every_subjects_consent() {
        for (artifact, action) in [
            (Recording, Download),
            (Transcript, Export),
            (LiveCaptions, View),
        ] {
            let item = Item {
                round: ROUND,
                artifact,
            };
            let audience = [Recipient {
                scope: HOST,
                action,
            }];
            let terms = Terms {
                item,
                audience: &audience,
                ..TERMS
            };
            let people = roster(terms);
            let mut s = snapshot(terms, &people);
            assert_eq!(s.check_capture(item, 99), Ok(()));
            assert_eq!(deliver(&s, action, 99), Ok(()));

            let other = Item {
                artifact: if artifact == Recording {
                    Transcript
                } else {
                    Recording
                },
                ..item
            };
            let wrong = Terms {
                item: other,
                ..terms
            };
            for approval in [None, Some(wrong)] {
                s.sp_c = approval;
                assert_eq!(s.check_capture(item, 99), Err(Denial::ApprovalRequired));
                assert_eq!(deliver(&s, action, 99), Err(Denial::ApprovalRequired));
            }
            let [host, member] = people;
            for consent in [
                Consent::Missing,
                Consent::Declined,
                Consent::Withdrawn,
                host.consent,
                Consent::Granted {
                    subject: MEMBER,
                    terms: wrong,
                },
            ] {
                let roster = [host, Participant { consent, ..member }];
                let denied = snapshot(terms, &roster);
                assert_eq!(denied.check_capture(item, 99), Err(Denial::ConsentRequired));
                assert_eq!(deliver(&denied, action, 99), Err(Denial::ConsentRequired));
            }
        }
    }

    #[test]
    fn extending_retention_or_changing_recipients_requires_fresh_decisions() {
        let people = roster(TERMS);
        let changed = [Recipient {
            scope: MEMBER,
            action: View,
        }];
        for terms in [
            Terms {
                expires_at_secs: 101,
                ..TERMS
            },
            Terms {
                audience: &changed,
                ..TERMS
            },
            Terms {
                item: Item {
                    round: Round {
                        generation: 7,
                        ..ROUND
                    },
                    ..RECORDING
                },
                ..TERMS
            },
        ] {
            let mut s = snapshot(terms, &people);
            s.sp_c = Some(TERMS);
            assert_eq!(
                s.check_capture(terms.item, 99),
                Err(Denial::ApprovalRequired)
            );
            s.sp_c = Some(terms);
            assert_eq!(
                s.check_capture(terms.item, 99),
                Err(Denial::ConsentRequired)
            );
        }
    }

    #[test]
    fn no_meeting_role_can_investigate_or_bypass_audience_or_live_grants() {
        let people = roster(TERMS);
        let s = snapshot(TERMS, &people);
        for role in [Role::Host, Role::Organizer] {
            let actor = session(HOST, role);
            let check =
                |grant: &Grant, purpose| s.check_delivery(RECORDING, &actor, grant, purpose, 99);
            assert_eq!(check(&grant(), Purpose::Participant(Download)), Ok(()));
            assert_eq!(
                check(&grant(), Purpose::Investigation),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                check(&grant(), Purpose::Participant(View)),
                Err(Denial::Forbidden)
            );
            let missing = Grant {
                scope: HOST,
                permissions: Permissions::default(),
            };
            assert_eq!(
                check(&missing, Purpose::Participant(Download)),
                Err(Denial::Access(artifact_authz::Denial::Forbidden))
            );
            let foreign = Grant {
                scope: MEMBER,
                ..grant()
            };
            assert_eq!(
                check(&foreign, Purpose::Participant(Download)),
                Err(Denial::Access(artifact_authz::Denial::InvalidScope))
            );
        }
        let other = session(MEMBER, Role::Host);
        let other_grant = Grant {
            scope: MEMBER,
            ..grant()
        };
        assert_eq!(
            s.check_delivery(
                RECORDING,
                &other,
                &other_grant,
                Purpose::Participant(Download),
                99
            ),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn notice_distinguishes_observed_capture_from_authority() -> Result<(), Denial> {
        let people = roster(TERMS);
        let mut s = snapshot(TERMS, &people);
        let viewer = session(MEMBER, Role::Attendee);
        assert!(!s.notice(RECORDING, &viewer, 99)?.delivery_blocked);
        s.sp_c = None;
        assert!(s.notice(RECORDING, &viewer, 99)?.delivery_blocked);
        s.sp_c = Some(TERMS);
        s.requested = Some(Operation {
            item: RECORDING,
            change: Change::Revoke,
            id: 9,
        });
        let notice = s.notice(RECORDING, &viewer, 99)?;
        assert_eq!(notice.item, RECORDING);
        assert_eq!(notice.capture, Capture::Active);
        assert!(notice.delivery_blocked);
        assert_eq!(notice.audience, TERMS.audience);
        assert_eq!(notice.expires_at_secs, 100);
        assert_eq!(notice.progress, Progress::Pending(Change::Revoke));
        for scope in [
            Scope {
                tenant_id: 7,
                ..MEMBER
            },
            Scope {
                principal_id: 9,
                ..MEMBER
            },
        ] {
            assert!(matches!(
                s.notice(RECORDING, &session(scope, Role::Attendee), 99),
                Err(Denial::Forbidden)
            ));
        }
        Ok(())
    }

    #[test]
    fn caption_delivery_requires_confirmed_live_capture() {
        let item = Item {
            artifact: LiveCaptions,
            ..RECORDING
        };
        let audience = [Recipient {
            scope: HOST,
            action: View,
        }];
        let terms = Terms {
            item,
            audience: &audience,
            ..TERMS
        };
        let people = roster(terms);
        let mut s = snapshot(terms, &people);
        s.capture = Capture::Stopped;
        assert_eq!(s.check_capture(item, 99), Ok(()));
        assert_eq!(deliver(&s, View, 99), Err(Denial::Forbidden));
        s.capture = Capture::Unknown;
        assert_eq!(s.check_capture(item, 99), Err(Denial::Forbidden));
        assert_eq!(deliver(&s, View, 99), Err(Denial::Forbidden));
    }

    #[test]
    fn expiration_is_immediate_even_without_a_cleanup_request() {
        let people = roster(TERMS);
        let mut s = snapshot(TERMS, &people);
        assert_eq!(deliver(&s, Download, 99), Ok(()));
        for now in [100, i64::MAX] {
            let pending = Progress::Pending(Change::Expire);
            assert_eq!(s.progress(RECORDING, now), Ok(pending));
            assert_eq!(
                s.check_capture(RECORDING, now),
                Err(Denial::Inactive(pending))
            );
            assert_eq!(deliver(&s, Download, now), Err(Denial::Inactive(pending)));
        }
        s.requested = Some(Operation {
            item: RECORDING,
            change: Change::Expire,
            id: 8,
        });
        assert_eq!(s.progress(RECORDING, 99), Err(Denial::InvalidOperation));
    }

    #[test]
    fn each_change_requires_a_matching_receipt_and_observed_stop() {
        let people = roster(TERMS);
        for (change, now) in [
            (Change::Revoke, 99),
            (Change::Expire, 100),
            (Change::Delete, 99),
        ] {
            let mut s = snapshot(TERMS, &people);
            let op = Operation {
                item: RECORDING,
                change,
                id: 10,
            };
            s.requested = Some(op);
            let pending = Progress::Pending(change);
            assert_eq!(
                s.check_capture(RECORDING, now),
                Err(Denial::Inactive(pending))
            );
            assert_eq!(deliver(&s, Download, now), Err(Denial::Inactive(pending)));
            s.capture = Capture::Stopped;
            assert_eq!(s.progress(RECORDING, now), Ok(pending));
            for stale in [
                Operation { id: 11, ..op },
                Operation {
                    item: Item {
                        artifact: Transcript,
                        ..RECORDING
                    },
                    ..op
                },
                Operation {
                    change: if change == Change::Delete {
                        Change::Revoke
                    } else {
                        Change::Delete
                    },
                    ..op
                },
            ] {
                s.confirmed = Some(stale);
                assert_eq!(s.progress(RECORDING, now), Err(Denial::InvalidOperation));
            }
            s.confirmed = Some(op);
            for capture in [Capture::Unknown, Capture::Active] {
                s.capture = capture;
                assert_eq!(s.progress(RECORDING, now), Ok(pending));
            }
            s.capture = Capture::Stopped;
            assert_eq!(s.progress(RECORDING, now), Ok(Progress::Confirmed(change)));
            assert_eq!(
                deliver(&s, Download, now),
                Err(Denial::Inactive(Progress::Confirmed(change)))
            );
        }
    }

    #[test]
    fn preservation_blocks_disposal_but_never_grants_access_or_prevents_revocation() {
        let people = roster(TERMS);
        let mut s = snapshot(TERMS, &people);
        s.capture = Capture::Stopped;
        for hold in [LegalHold::Unknown, LegalHold::Active] {
            s.hold = hold;
            s.requested = None;
            s.confirmed = None;
            assert_eq!(deliver(&s, Download, 99), Err(Denial::HoldUnresolved));
            for change in [Change::Delete, Change::Expire, Change::Revoke] {
                s.requested = Some(Operation {
                    item: RECORDING,
                    change,
                    id: 8,
                });
                s.confirmed = s.requested;
                let expected = if change == Change::Revoke {
                    Progress::Confirmed(change)
                } else if hold == LegalHold::Active {
                    Progress::Held(change)
                } else {
                    Progress::Pending(change)
                };
                assert_eq!(s.progress(RECORDING, 100), Ok(expected));
                assert_eq!(deliver(&s, Download, 100), Err(Denial::Inactive(expected)));
            }
        }
    }

    #[test]
    fn reject_wrong_room_tenant_generation_and_invalid_times() {
        let people = roster(TERMS);
        let s = snapshot(TERMS, &people);
        for room in [
            Room {
                tenant_id: 7,
                ..ROUND.scope
            },
            Room {
                meeting_id: 7,
                ..ROUND.scope
            },
            Room {
                room: 7,
                ..ROUND.scope
            },
        ] {
            let item = Item {
                round: Round {
                    scope: room,
                    ..ROUND
                },
                ..RECORDING
            };
            assert_eq!(s.check_capture(item, 99), Err(Denial::InvalidScope));
        }
        let invalid = Item {
            round: Round {
                generation: 0,
                ..ROUND
            },
            ..RECORDING
        };
        let terms = Terms {
            item: invalid,
            ..TERMS
        };
        assert_eq!(
            snapshot(terms, &people).check_capture(invalid, 99),
            Err(Denial::InvalidScope)
        );
        assert_eq!(s.check_capture(RECORDING, 0), Err(Denial::InvalidTime));
    }

    #[test]
    fn reject_duplicate_foreign_guest_or_oversize_inputs() {
        let [host, member] = roster(TERMS);
        let foreign = Scope {
            tenant_id: 7,
            ..MEMBER
        };
        let no_people: &[Participant<'_>] = &[];
        for roster in [
            no_people,
            &[host, host],
            &[
                host,
                Participant {
                    scope: foreign,
                    ..member
                },
            ],
            &[host; MAX_PARTICIPANTS + 1],
        ] {
            assert_eq!(
                snapshot(TERMS, roster).check_capture(RECORDING, 99),
                Err(Denial::InvalidRoster)
            );
        }
        for role in [Role::Guest, Role::External] {
            let roster = [host, Participant { role, ..member }];
            assert_eq!(
                snapshot(TERMS, &roster).check_capture(RECORDING, 99),
                Err(Denial::Forbidden)
            );
        }
        let view = Recipient {
            scope: HOST,
            action: View,
        };
        let nobody: &[Recipient] = &[];
        for audience in [
            nobody,
            &[view, view],
            &[Recipient {
                scope: foreign,
                ..view
            }],
            &[view; MAX_PARTICIPANTS + 1],
        ] {
            let terms = Terms { audience, ..TERMS };
            assert_eq!(
                snapshot(terms, &[host, member]).check_capture(RECORDING, 99),
                Err(Denial::InvalidAudience)
            );
        }
    }
}
