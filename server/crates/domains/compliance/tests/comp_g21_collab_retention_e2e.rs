//! G21 (#1153) collaboration purge preflight over a single tenant's snapshot.

use setjoin_compliance::collab_case_hold::{
    Actor, Case, CaseHolds, Decision, Error, Item, Kind, ReleaseGrant, RetentionPolicy, Scope,
    Source, Target,
};

const DAY: i64 = 86_400;
const CREATED: i64 = 1_700_000_123;
const LAST_SECOND: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const TENANT: i64 = 11;
const CASE: Case = Case {
    tenant_id: TENANT,
    case_id: 23,
    custodian_id: 37,
};
const ACTOR: Actor = Actor {
    tenant_id: TENANT,
    user_id: CASE.custodian_id,
};
const GRANT: ReleaseGrant = ReleaseGrant {
    case: CASE,
    hold_id: 41,
};
const RECORDING: Item = Item {
    tenant_id: TENANT,
    source: Source::Meeting(7),
    kind: Kind::Recording,
    item_id: 53,
    created_at_unix_seconds: CREATED,
};

fn target(scope: Scope) -> Target {
    Target {
        tenant_id: TENANT,
        scope,
    }
}

fn policy(scope: Scope, retain_days: Option<i64>) -> RetentionPolicy {
    RetentionPolicy {
        target: target(scope),
        retain_days,
    }
}

#[test]
fn releasing_a_tenant_hold_preserves_other_holds_and_retention_windows() -> Result<(), Error> {
    // Deliberately collide source IDs across namespaces and item IDs across kinds.
    let message = Item {
        source: Source::Channel(7),
        kind: Kind::ChatMessage,
        ..RECORDING
    };
    let attachment = Item {
        kind: Kind::Attachment,
        ..message
    };
    let transcript = Item {
        kind: Kind::Transcript,
        ..RECORDING
    };
    let policies = [
        policy(Scope::Tenant, Some(1)),
        policy(Scope::Kind(Kind::Attachment), None),
        policy(Scope::Source(RECORDING.source), Some(3)),
    ];
    let mut holds = CaseHolds::new(TENANT)?;
    let second = ReleaseGrant {
        case: Case {
            case_id: 24,
            ..CASE
        },
        hold_id: 42,
    };
    holds.place(GRANT.hold_id, CASE, target(Scope::Tenant))?;
    holds.place(
        second.hold_id,
        second.case,
        target(Scope::Item {
            kind: transcript.kind,
            item_id: transcript.item_id,
        }),
    )?;
    let deadline = CREATED + 3 * DAY;
    let before = |holds: &CaseHolds, item| holds.evaluate(item, &policies, deadline - 1);
    for item in [message, attachment, RECORDING, transcript] {
        assert_eq!(before(&holds, item), Ok(Decision::LegalHold));
    }

    holds.release(GRANT.hold_id, ACTOR, Some(GRANT))?;
    assert_eq!(before(&holds, message), Ok(Decision::EligibleForPurge));
    assert_eq!(before(&holds, attachment), Ok(Decision::RetainIndefinitely));
    let retained = Decision::RetainUntil {
        unix_seconds: deadline,
    };
    assert_eq!(before(&holds, RECORDING), Ok(retained));
    assert_eq!(before(&holds, transcript), Ok(Decision::LegalHold));
    let sibling = Item {
        item_id: 54,
        ..transcript
    };
    assert_eq!(before(&holds, sibling), Ok(retained));
    assert_eq!(
        holds.evaluate(transcript, &policies, deadline),
        Ok(Decision::LegalHold)
    );
    holds.release(second.hold_id, ACTOR, Some(second))?;
    assert_eq!(
        holds.evaluate(transcript, &policies, deadline),
        Ok(Decision::EligibleForPurge)
    );
    Ok(())
}

#[test]
fn release_requires_the_exact_binding_and_never_recycles_the_hold_id() -> Result<(), Error> {
    let mut holds = CaseHolds::new(TENANT)?;
    let meeting = target(Scope::Source(RECORDING.source));
    let id = GRANT.hold_id;
    let other_actor = Actor {
        user_id: 38,
        ..ACTOR
    };
    let other_case = Case {
        case_id: 24,
        ..CASE
    };
    let reassigned = Case {
        custodian_id: other_actor.user_id,
        ..CASE
    };
    let other_hold = ReleaseGrant {
        hold_id: 42,
        ..GRANT
    };
    let grant_for = |case| Some(ReleaseGrant { case, ..GRANT });
    holds.place(id, CASE, meeting)?;
    assert_eq!(
        holds.place(id, other_case, meeting),
        Err(Error::DuplicateHold)
    );
    assert_eq!(
        holds.release(other_hold.hold_id, ACTOR, Some(other_hold)),
        Err(Error::UnknownHold)
    );
    for (actor, grant) in [
        (ACTOR, None),
        (ACTOR, Some(other_hold)),
        (ACTOR, grant_for(other_case)),
        (other_actor, Some(GRANT)),
        (other_actor, grant_for(reassigned)),
    ] {
        assert_eq!(holds.release(id, actor, grant), Err(Error::Forbidden));
        assert_eq!(
            holds.evaluate(RECORDING, &[], CREATED),
            Ok(Decision::LegalHold)
        );
    }
    holds.release(id, ACTOR, Some(GRANT))?;
    assert_eq!(
        holds.release(id, ACTOR, Some(GRANT)),
        Err(Error::AlreadyReleased)
    );
    assert_eq!(
        holds.place(id, other_case, meeting),
        Err(Error::DuplicateHold)
    );
    let channel = policy(Scope::Source(Source::Channel(7)), Some(1));
    assert_eq!(
        holds.evaluate(RECORDING, &[channel], CREATED + DAY),
        Ok(Decision::NoMatchingPolicy)
    );
    Ok(())
}

#[test]
fn foreign_rows_and_grants_cannot_change_local_coverage() -> Result<(), Error> {
    let mut holds = CaseHolds::new(TENANT)?;
    let id = GRANT.hold_id;
    let local = target(Scope::Tenant);
    let foreign = Target {
        tenant_id: 12,
        ..local
    };
    let case = Case {
        tenant_id: 12,
        ..CASE
    };
    assert_eq!(holds.place(id, case, local), Err(Error::TenantMismatch));
    assert_eq!(holds.place(id, CASE, foreign), Err(Error::TenantMismatch));
    holds.place(id, CASE, local)?;
    let actor = Actor {
        tenant_id: 12,
        ..ACTOR
    };
    let grant = ReleaseGrant { case, ..GRANT };
    assert_eq!(
        holds.release(id, actor, Some(GRANT)),
        Err(Error::TenantMismatch)
    );
    assert_eq!(
        holds.release(id, ACTOR, Some(grant)),
        Err(Error::TenantMismatch)
    );

    let item = Item {
        tenant_id: 12,
        ..RECORDING
    };
    let forever = policy(Scope::Tenant, None);
    let mixed = [
        forever,
        RetentionPolicy {
            target: foreign,
            ..forever
        },
    ];
    assert_eq!(
        holds.evaluate(item, &[forever], CREATED),
        Err(Error::TenantMismatch)
    );
    assert_eq!(
        holds.evaluate(RECORDING, &mixed, CREATED),
        Err(Error::TenantMismatch)
    );
    assert_eq!(
        holds.evaluate(RECORDING, &[forever], CREATED),
        Ok(Decision::LegalHold)
    );
    Ok(())
}

#[test]
fn invalid_ids_do_not_reserve_a_hold_or_allow_purge() -> Result<(), Error> {
    let mut holds = CaseHolds::new(TENANT)?;
    let id = GRANT.hold_id;
    let all = target(Scope::Tenant);
    let expired = policy(Scope::Tenant, Some(1));
    let now = CREATED + DAY;
    for bad in [0, -1] {
        assert!(matches!(CaseHolds::new(bad), Err(Error::InvalidId)));
        assert_eq!(holds.place(bad, CASE, all), Err(Error::InvalidId));
        let case = Case {
            case_id: bad,
            ..CASE
        };
        let unassigned = Case {
            custodian_id: bad,
            ..CASE
        };
        assert_eq!(holds.place(id, case, all), Err(Error::InvalidId));
        assert_eq!(holds.place(id, unassigned, all), Err(Error::InvalidId));
        for scope in [
            Scope::Source(Source::Channel(bad)),
            Scope::Source(Source::Meeting(bad)),
            Scope::Item {
                kind: Kind::Attachment,
                item_id: bad,
            },
        ] {
            assert_eq!(holds.place(id, CASE, target(scope)), Err(Error::InvalidId));
            assert_eq!(
                holds.evaluate(RECORDING, &[expired, policy(scope, None)], now),
                Err(Error::InvalidId)
            );
        }
        for item in [
            Item {
                item_id: bad,
                ..RECORDING
            },
            Item {
                source: Source::Meeting(bad),
                ..RECORDING
            },
        ] {
            assert_eq!(holds.evaluate(item, &[expired], now), Err(Error::InvalidId));
        }
    }
    assert_eq!(
        holds.evaluate(RECORDING, &[expired], now),
        Ok(Decision::EligibleForPurge)
    );
    holds.place(id, CASE, all)?;
    assert_eq!(
        holds.evaluate(RECORDING, &[expired], now),
        Ok(Decision::LegalHold)
    );
    Ok(())
}

#[test]
fn longest_matching_deadline_can_end_at_the_last_supported_second() -> Result<(), Error> {
    let holds = CaseHolds::new(TENANT)?;
    let item = Item {
        created_at_unix_seconds: LAST_SECOND - 2 * DAY,
        ..RECORDING
    };
    let short = policy(Scope::Tenant, Some(1));
    let long = policy(Scope::Kind(item.kind), Some(2));
    for policies in [[short, long], [long, short]] {
        assert_eq!(
            holds.evaluate(item, &policies, LAST_SECOND - 1),
            Ok(Decision::RetainUntil {
                unix_seconds: LAST_SECOND
            })
        );
        assert_eq!(
            holds.evaluate(item, &policies, LAST_SECOND),
            Ok(Decision::EligibleForPurge)
        );
        assert_eq!(
            holds.evaluate(item, &policies, LAST_SECOND + 1),
            Err(Error::InvalidTime)
        );
        let late = Item {
            created_at_unix_seconds: item.created_at_unix_seconds + 1,
            ..item
        };
        assert_eq!(
            holds.evaluate(late, &policies, LAST_SECOND),
            Err(Error::InvalidTime)
        );
    }
    Ok(())
}

#[test]
fn invalid_times_are_rejected_even_with_a_hold_or_indefinite_policy() -> Result<(), Error> {
    let mut holds = CaseHolds::new(TENANT)?;
    holds.place(GRANT.hold_id, CASE, target(Scope::Tenant))?;
    let forever = policy(Scope::Tenant, None);
    for days in [-1, 0, i64::MAX] {
        let invalid = policy(Scope::Kind(RECORDING.kind), Some(days));
        assert_eq!(
            holds.evaluate(RECORDING, &[forever, invalid], CREATED),
            Err(Error::InvalidTime)
        );
    }
    for created_at_unix_seconds in [-1, CREATED + 1] {
        let item = Item {
            created_at_unix_seconds,
            ..RECORDING
        };
        assert_eq!(
            holds.evaluate(item, &[forever], CREATED),
            Err(Error::InvalidTime)
        );
    }
    Ok(())
}
