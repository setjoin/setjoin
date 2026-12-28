use super::*;
use crate::registry_data::SWITCHES;
use Denial::*;

const SESSION: Scope = Scope {
    tenant: 11,
    actor: 23,
    auth_generation: 37,
};

fn access() -> Access {
    let actor = ActorId::new(SESSION.actor).unwrap();
    Access::checked(SESSION, actor, Generation(41), true).unwrap()
}

fn key(raw: &str) -> WorkloadKey {
    WorkloadKey::try_from(raw).unwrap()
}

#[test]
fn only_registered_workloads_are_admitted_and_all_start_off() -> Result<(), Denial> {
    let switches = WorkloadSwitches::new(access(), 1, &[])?;
    let enabled = switches.enabled(access(), 1)?;
    assert!(enabled.is_empty());
    for entry in &SWITCHES {
        let parsed = WorkloadKey::try_from(entry.key);
        if entry.category == SwitchCategory::Workload {
            assert_eq!(parsed?.as_str(), entry.key);
        } else {
            assert_eq!(parsed, Err(UnknownWorkload));
        }
    }
    for raw in [
        "",
        "meet",
        "feature.meet ",
        "Feature.meet",
        "feature.meet\0",
        "feature.meet_unknown",
        "feature.imap",
        "meet.guest_access",
    ] {
        assert_eq!(WorkloadKey::try_from(raw), Err(UnknownWorkload));
        for edge in [(raw, "feature.meet"), ("feature.meet", raw)] {
            assert_eq!(
                WorkloadSwitches::new(access(), 1, &[edge]).unwrap_err(),
                UnknownWorkload
            );
        }
    }
    Ok(())
}

#[test]
fn reject_missing_grant_invalid_or_substituted_identity_and_zero_generations() {
    let owner = ActorId::new(SESSION.actor).unwrap();
    let check =
        |scope, generation, grant| Access::checked(scope, owner, Generation(generation), grant);
    assert_eq!(check(SESSION, 1, false), Err(Unauthorized));
    assert_eq!(check(SESSION, 0, true), Err(Unauthorized));
    let expired = Scope {
        auth_generation: 0,
        ..SESSION
    };
    assert_eq!(check(expired, 1, true), Err(Unauthorized));
    for invalid in [i64::MIN, -1, 0] {
        assert!(ActorId::new(invalid).is_err());
        let scope = Scope {
            tenant: invalid,
            ..SESSION
        };
        assert_eq!(check(scope, 1, true), Err(Unauthorized));
    }
    for actor in [-1, 0, SESSION.actor + 1] {
        assert_eq!(
            check(Scope { actor, ..SESSION }, 1, true),
            Err(Unauthorized)
        );
    }
}

#[test]
fn reads_changes_and_emergency_cuts_are_bound_to_the_same_owner_and_session() -> Result<(), Denial>
{
    let meet = key("feature.meet");
    let mut switches = WorkloadSwitches::new(access(), 1, &[])?;
    switches.apply(access(), 1, &[(meet, true)])?;
    let foreign = || {
        let mut tenant = access();
        tenant.scope.tenant += 1;
        let mut owner = access();
        owner.scope.actor += 1;
        let mut session = access();
        session.scope.auth_generation += 1;
        let mut principal = access();
        principal.principal_generation.0 += 1;
        [tenant, owner, session, principal]
    };
    for other in foreign() {
        assert_eq!(switches.enabled(other, 2), Err(Unauthorized));
    }
    for other in foreign() {
        assert_eq!(
            switches.apply(other, 2, &[(meet, false)]),
            Err(Unauthorized)
        );
    }
    for other in foreign() {
        assert_eq!(
            switches.emergency_disable(other, 2, meet),
            Err(Unauthorized)
        );
    }
    assert_eq!(switches.enabled(access(), 2)?, &BTreeSet::from([meet]));
    assert_eq!(format!("{:?}", access()), "Access([redacted])");
    assert_eq!(format!("{switches:?}"), "WorkloadSwitches([redacted])");
    Ok(())
}

#[test]
fn reject_duplicate_edges_and_cycles_even_in_disabled_components() {
    let meet = "feature.meet";
    let tasks = "feature.tasks";
    let chat = "feature.chat";
    for edges in [
        vec![(meet, meet)],
        vec![(meet, "feature.meet_captions")],
        vec![(tasks, meet), (chat, tasks), (meet, chat)],
    ] {
        assert_eq!(
            WorkloadSwitches::new(access(), 1, &edges).unwrap_err(),
            DependencyCycle
        );
    }
    let duplicate = [(tasks, meet), (tasks, meet)];
    assert_eq!(
        WorkloadSwitches::new(access(), 1, &duplicate).unwrap_err(),
        DuplicateDependency
    );
}

#[test]
fn missing_prerequisites_and_duplicate_writes_reject_the_entire_batch() -> Result<(), Denial> {
    let mut switches = WorkloadSwitches::new(access(), 1, &[])?;
    let meet = key("feature.meet");
    let drive = key("feature.drive");
    let recording = key("feature.meet_recording");
    assert_eq!(switches.apply(access(), 1, &[]), Err(EmptyChange));
    for value in [true, false] {
        let changes = [(meet, true), (meet, value)];
        assert_eq!(switches.apply(access(), 1, &changes), Err(DuplicateChange));
    }
    for prerequisite in [meet, drive] {
        let partial = [(prerequisite, true), (recording, true)];
        assert_eq!(
            switches.apply(access(), 1, &partial),
            Err(UnsatisfiedDependency)
        );
    }
    assert!(switches.enabled(access(), 1)?.is_empty());
    let changes = [(recording, true), (drive, true), (meet, true)];
    assert_eq!(switches.apply(access(), 1, &changes), Ok(2));
    assert_eq!(switches.apply(access(), 2, &changes), Ok(2));
    let remove = [(meet, false), (recording, false)];
    assert_eq!(switches.apply(access(), 2, &remove), Ok(3));
    assert_eq!(switches.enabled(access(), 3)?, &BTreeSet::from([drive]));
    Ok(())
}

#[test]
fn emergency_cut_removes_a_diamond_and_transitive_dependents_only() -> Result<(), Denial> {
    let edges = [
        ("feature.meet", "feature.tasks"),
        ("feature.drive", "feature.tasks"),
        ("feature.chat", "feature.meet_recording"),
    ];
    let mut switches = WorkloadSwitches::new(access(), 7, &edges)?;
    let tasks = key("feature.tasks");
    let notes = key("feature.notes");
    let changes = [
        (key("chat.channel_creation"), true),
        (key("feature.chat"), true),
        (key("feature.meet_recording"), true),
        (key("feature.office_editing"), true),
        (key("feature.meet"), true),
        (key("feature.drive"), true),
        (notes, true),
        (tasks, true),
    ];
    assert_eq!(switches.apply(access(), 7, &changes), Ok(8));
    assert_eq!(
        switches.apply(access(), 8, &[(tasks, false)]),
        Err(UnsatisfiedDependency)
    );
    assert_eq!(switches.enabled(access(), 8)?.len(), changes.len());
    assert_eq!(switches.emergency_disable(access(), 8, tasks), Ok(9));
    assert_eq!(switches.enabled(access(), 9)?, &BTreeSet::from([notes]));
    assert_eq!(switches.emergency_disable(access(), 9, tasks), Ok(9));
    assert_eq!(switches.apply(access(), 9, &[(tasks, true)]), Ok(10));
    assert_eq!(
        switches.enabled(access(), 10)?,
        &BTreeSet::from([notes, tasks])
    );
    Ok(())
}

#[test]
fn cutting_drive_leaves_independent_meeting_functions_on() -> Result<(), Denial> {
    let mut switches = WorkloadSwitches::new(access(), 1, &[])?;
    let meet = key("feature.meet");
    let drive = key("feature.drive");
    let captions = key("feature.meet_captions");
    let changes = [
        (meet, true),
        (drive, true),
        (captions, true),
        (key("feature.office_local_open"), true),
        (key("feature.meet_document_presentation"), true),
    ];
    switches.apply(access(), 1, &changes)?;
    switches.emergency_disable(access(), 2, drive)?;
    assert_eq!(
        switches.enabled(access(), 3)?,
        &BTreeSet::from([meet, captions])
    );
    switches.emergency_disable(access(), 3, meet)?;
    assert!(switches.enabled(access(), 4)?.is_empty());
    Ok(())
}

#[test]
fn stale_or_future_revisions_cannot_disable_or_reenable() -> Result<(), Denial> {
    assert_eq!(
        WorkloadSwitches::new(access(), 0, &[]).unwrap_err(),
        StaleRevision
    );
    let mut switches = WorkloadSwitches::new(access(), 1, &[])?;
    let meet = key("feature.meet");
    switches.apply(access(), 1, &[(meet, true)])?;
    for revision in [0, 1, 3, u64::MAX] {
        assert_eq!(switches.enabled(access(), revision), Err(StaleRevision));
        assert_eq!(
            switches.emergency_disable(access(), revision, meet),
            Err(StaleRevision)
        );
    }
    assert_eq!(switches.emergency_disable(access(), 2, meet), Ok(3));
    assert_eq!(
        switches.apply(access(), 2, &[(meet, true)]),
        Err(StaleRevision)
    );
    assert!(switches.enabled(access(), 3)?.is_empty());
    Ok(())
}

#[test]
fn revision_exhaustion_never_traps_an_enabled_workload() -> Result<(), Denial> {
    let start = u64::MAX - 3;
    let mut switches = WorkloadSwitches::new(access(), start, &[])?;
    let meet = key("feature.meet");
    let chat = key("feature.chat");
    let notes = key("feature.notes");
    let all = [(meet, true), (chat, true), (notes, true)];
    assert_eq!(
        switches.apply(access(), start, &all),
        Err(RevisionExhausted)
    );
    let first = switches.apply(access(), start, &all[..2])?;
    let second = switches.emergency_disable(access(), first, chat)?;
    let last = switches.emergency_disable(access(), second, meet)?;
    assert_eq!(last, u64::MAX);
    assert_eq!(switches.apply(access(), last, &all), Err(RevisionExhausted));
    assert!(switches.enabled(access(), last)?.is_empty());
    Ok(())
}
