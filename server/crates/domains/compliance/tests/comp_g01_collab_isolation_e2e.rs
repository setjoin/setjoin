//! G01 (#1005), synthetic collaboration cases from sections 4 and 7.1.
//! These in-memory checks take membership snapshots and grants as inputs.

use setjoin_compliance::collab_case_hold::{
    Actor, Case, CaseHolds, Decision, Error, Item, Kind, ReleaseGrant, RetentionPolicy, Scope,
    Source, Target,
};
use setjoin_contracts::authority::{
    AuthorityKey, ChatAttachmentFacts, DriveRole, MeetingMembership, MeetingRole, ResourceScope,
};
use setjoin_contracts::error::ContractError;
use setjoin_contracts::ids::{ActorId, Generation, MeetingId, SpaceId};

const CASE: Case = Case {
    tenant_id: 1,
    case_id: 12,
    custodian_id: 23,
};
const CUSTODIAN: Actor = Actor {
    tenant_id: CASE.tenant_id,
    user_id: CASE.custodian_id,
};
const GRANT: ReleaseGrant = ReleaseGrant {
    case: CASE,
    hold_id: 34,
};
const POLICY: RetentionPolicy = RetentionPolicy {
    target: Target {
        tenant_id: CASE.tenant_id,
        scope: Scope::Tenant,
    },
    retain_days: Some(1),
};
const NOW: i64 = 2 * 86_400;

fn held_source(source: Source) -> Result<CaseHolds, Error> {
    let mut holds = CaseHolds::new(CASE.tenant_id)?;
    let target = Target {
        tenant_id: CASE.tenant_id,
        scope: Scope::Source(source),
    };
    holds.place(GRANT.hold_id, CASE, target)?;
    Ok(holds)
}

fn item(source: Source, kind: Kind) -> Item {
    Item {
        tenant_id: CASE.tenant_id,
        source,
        kind,
        item_id: 45,
        created_at_unix_seconds: 100,
    }
}

#[test]
fn held_attachments_respect_the_current_membership_history_floor() -> Result<(), Error> {
    let attachment = item(Source::Channel(7), Kind::Attachment);
    let mut holds = held_source(attachment.source)?;
    let created = attachment.created_at_unix_seconds * 1_000_000;
    // F-01/F-04. Membership is already resolved. Re-entry supplies a new floor.
    let first_join = ChatAttachmentFacts {
        message_deleted: false,
        message_seq: 41,
        created_at_micros: created,
        history_floor_seq: None,
        joined_at_micros: created + 1,
    };
    let rejoined = ChatAttachmentFacts {
        history_floor_seq: Some(40),
        joined_at_micros: created,
        ..first_join
    };
    let at_floor = ChatAttachmentFacts {
        message_seq: 40,
        ..rejoined
    };
    let before_join = ChatAttachmentFacts {
        joined_at_micros: created + 1,
        ..rejoined
    };
    let deleted = ChatAttachmentFacts {
        message_deleted: true,
        ..rejoined
    };
    for (scenario, facts, visible) in [
        ("first join with retained history", first_join, true),
        ("re-entry at sequence floor", at_floor, false),
        ("re-entry before join time", before_join, false),
        ("first new message at join time", rejoined, true),
        ("deleted parent", deleted, false),
    ] {
        assert_eq!(
            (
                holds.evaluate(attachment, &[POLICY], NOW)?,
                facts.visible_with_membership()
            ),
            (Decision::LegalHold, visible),
            "{scenario}"
        );
    }
    holds.release(GRANT.hold_id, CUSTODIAN, Some(GRANT))?;
    assert_eq!(
        holds.evaluate(attachment, &[POLICY], NOW)?,
        Decision::EligibleForPurge
    );
    Ok(())
}

#[test]
fn a_hold_cannot_substitute_for_current_attachment_authority() -> Result<(), Error> {
    let attachment = item(Source::Channel(7), Kind::Attachment);
    let mut holds = held_source(attachment.source)?;
    // F-01/F-06. C1's bound space and the ordinary S2 space have independent grants.
    let first = AuthorityKey {
        actor: ActorId::new(56).unwrap(),
        scope: ResourceScope::Drive(SpaceId::new(67).unwrap()),
        generation: Generation(1),
    };
    let direct = AuthorityKey {
        scope: ResourceScope::Drive(SpaceId::new(68).unwrap()),
        ..first
    };
    let removed = AuthorityKey {
        generation: Generation(2),
        ..first
    };
    let rejoined = AuthorityKey {
        generation: Generation(3),
        ..first
    };
    let custodian = AuthorityKey {
        actor: ActorId::new(CASE.custodian_id).unwrap(),
        ..first
    };
    let member = Actor {
        tenant_id: CASE.tenant_id,
        user_id: first.actor.get(),
    };
    assert_eq!(
        holds.release(GRANT.hold_id, member, Some(GRANT)),
        Err(Error::Forbidden)
    );
    assert_eq!(
        holds.evaluate(attachment, &[POLICY], NOW)?,
        Decision::LegalHold
    );
    for (request, current, expected) in [
        (first, first, Ok(())),
        (first, removed, Err(ContractError::StaleAuthority)),
        (first, rejoined, Err(ContractError::StaleAuthority)),
        (rejoined, rejoined, Ok(())),
        (direct, direct, Ok(())),
        (first, direct, Err(ContractError::ScopeMismatch)),
        (direct, first, Err(ContractError::ScopeMismatch)),
        (first, custodian, Err(ContractError::ActorMismatch)),
    ] {
        assert_eq!(
            request.check_current(current),
            expected,
            "{request:?} vs {current:?}"
        );
    }
    Ok(())
}

#[test]
fn recording_attendance_and_case_release_are_independent() -> Result<(), Error> {
    let meeting = MeetingId::new(7).unwrap();
    let recording = item(Source::Meeting(meeting.get()), Kind::Recording);
    let mut holds = held_source(recording.source)?;
    // F-05. A former attendee can retain a Drive role after leaving the live meeting.
    let attendee = MeetingMembership {
        actor: ActorId::new(56).unwrap(),
        meeting,
        role: MeetingRole::Member,
        joined: true,
        left: true,
        banned: false,
    };
    let host = MeetingMembership {
        role: MeetingRole::Host,
        ..attendee
    };
    let banned = MeetingMembership {
        banned: true,
        ..attendee
    };
    let absent = MeetingMembership {
        joined: false,
        ..attendee
    };
    for (membership, expected) in [
        (attendee, Some(DriveRole::Viewer)),
        (host, Some(DriveRole::Manager)),
        (banned, None),
        (absent, None),
    ] {
        assert_eq!(membership.live_role(), None);
        assert_eq!(membership.derived_drive_role(), expected, "{membership:?}");
        let actor = Actor {
            tenant_id: CASE.tenant_id,
            user_id: membership.actor.get(),
        };
        assert_eq!(
            holds.release(GRANT.hold_id, actor, Some(GRANT)),
            Err(Error::Forbidden)
        );
        assert_eq!(
            holds.evaluate(recording, &[POLICY], NOW)?,
            Decision::LegalHold
        );
    }
    assert_eq!(
        holds.release(GRANT.hold_id, CUSTODIAN, None),
        Err(Error::Forbidden)
    );
    holds.release(GRANT.hold_id, CUSTODIAN, Some(GRANT))?;
    assert_eq!(
        holds.evaluate(recording, &[POLICY], NOW)?,
        Decision::EligibleForPurge
    );
    Ok(())
}

#[test]
fn colliding_ids_do_not_extend_coverage_or_transfer_release_authority() -> Result<(), Error> {
    let channel = Source::Channel(7);
    let meeting = Source::Meeting(7);
    let mut holds = held_source(channel)?;
    let foreign = Case {
        tenant_id: 2,
        ..CASE
    };
    let foreign_actor = Actor {
        tenant_id: foreign.tenant_id,
        ..CUSTODIAN
    };
    let foreign_grant = ReleaseGrant {
        case: foreign,
        ..GRANT
    };
    let other_case = ReleaseGrant {
        case: Case {
            case_id: 13,
            ..CASE
        },
        ..GRANT
    };
    let other_hold = ReleaseGrant {
        hold_id: 35,
        ..GRANT
    };

    for (actor, grant, error) in [
        (foreign_actor, GRANT, Error::TenantMismatch),
        (CUSTODIAN, foreign_grant, Error::TenantMismatch),
        (foreign_actor, foreign_grant, Error::TenantMismatch),
        (CUSTODIAN, other_case, Error::Forbidden),
        (CUSTODIAN, other_hold, Error::Forbidden),
    ] {
        assert_eq!(holds.release(GRANT.hold_id, actor, Some(grant)), Err(error));
        assert_eq!(
            holds.evaluate(item(channel, Kind::ChatMessage), &[POLICY], NOW)?,
            Decision::LegalHold
        );
    }

    for (source, kind, expected) in [
        (channel, Kind::ChatMessage, Decision::LegalHold),
        (channel, Kind::Attachment, Decision::LegalHold),
        (
            Source::Channel(8),
            Kind::Attachment,
            Decision::EligibleForPurge,
        ),
        (meeting, Kind::Recording, Decision::EligibleForPurge),
        (meeting, Kind::Transcript, Decision::EligibleForPurge),
    ] {
        let local = item(source, kind);
        let remote = Item {
            tenant_id: foreign.tenant_id,
            ..local
        };
        assert_eq!(
            holds.evaluate(remote, &[POLICY], NOW),
            Err(Error::TenantMismatch)
        );
        assert_eq!(holds.evaluate(local, &[POLICY], NOW)?, expected, "{kind:?}");
    }
    holds.release(GRANT.hold_id, CUSTODIAN, Some(GRANT))?;
    assert_eq!(
        holds.release(GRANT.hold_id, CUSTODIAN, Some(GRANT)),
        Err(Error::AlreadyReleased)
    );
    for kind in [Kind::ChatMessage, Kind::Attachment] {
        assert_eq!(
            holds.evaluate(item(channel, kind), &[POLICY], NOW)?,
            Decision::EligibleForPurge
        );
    }
    Ok(())
}
