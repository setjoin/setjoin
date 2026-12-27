use super::*;
use Denial::*;

const START: Timestamp = Timestamp::constant(1_800_000_000, 0);
const LAST: Timestamp = Timestamp::constant(1_800_000_000, 999_999_999);
const END: Timestamp = Timestamp::constant(1_800_000_001, 0);
const LATER: Timestamp = Timestamp::constant(1_800_000_002, 0);

const FILES: Source = Source {
    source_id: 11,
    organization_id: 17,
    scope: ObjectScope::Files { root_id: 23 },
};
// Same numeric object in the same organization and connector.
const TEAMS: Source = Source {
    scope: ObjectScope::Teams { team_id: 23 },
    ..FILES
};

fn key() -> ProjectKey {
    ProjectKey {
        tenant_id: 1,
        owner: ActorId::new(2).unwrap(),
        project_id: 3,
    }
}

fn binding(source: Source) -> Binding {
    Binding {
        project: key(),
        source,
    }
}

fn grant(binding: Binding) -> Authorization {
    Authorization::Inventory {
        binding,
        expires_at: END,
    }
}

fn start(source: Source) -> (MigrationProject, InventoryRun) {
    MigrationProject::create(key(), source, grant(binding(source)), START).unwrap()
}

fn report(run: &InventoryRun) -> Inventory<'_> {
    Inventory {
        run,
        binding: run.binding(),
        complete: true,
        expected: Some(1),
        observed: 1,
    }
}

#[test]
fn both_scopes_allow_only_read_only_inventory_and_one_completion() {
    for source in [FILES, TEAMS] {
        let (mut project, run) = start(source);
        assert_eq!(run.binding(), binding(source));
        assert_eq!(run.expires_at(), END);
        assert_eq!(InventoryRun::TARGET_WRITES, 0);
        let auth = grant(binding(source));
        assert_eq!(
            project
                .finish(key(), report(&run), auth, LAST)
                .unwrap()
                .get(),
            1
        );
        assert_eq!(
            project.finish(key(), report(&run), auth, LAST),
            Err(StaleRun)
        );
    }
}

#[test]
fn mailbox_desktop_missing_and_other_inventory_are_never_authority() {
    for (source, other) in [(FILES, TEAMS), (TEAMS, FILES)] {
        for auth in [
            Authorization::Mailbox,
            Authorization::DesktopSignIn,
            Authorization::Missing,
            grant(binding(other)),
        ] {
            assert_eq!(
                MigrationProject::create(key(), source, auth, START).unwrap_err(),
                Unauthorized
            );
            let (mut project, run) = start(source);
            let empty = Inventory {
                expected: Some(0),
                observed: 0,
                ..report(&run)
            };
            assert_eq!(project.finish(key(), empty, auth, LAST), Err(Unauthorized));
            assert_eq!(
                project.finish(key(), report(&run), grant(binding(source)), LAST),
                Err(StaleRun)
            );
        }
    }
}

fn foreign_keys() -> [ProjectKey; 3] {
    [
        ProjectKey {
            tenant_id: 2,
            ..key()
        },
        ProjectKey {
            owner: ActorId::new(3).unwrap(),
            ..key()
        },
        ProjectKey {
            project_id: 4,
            ..key()
        },
    ]
}

#[test]
fn foreign_callers_cannot_cancel_switch_or_consume_the_owners_run() {
    let (mut project, run) = start(FILES);
    for foreign in foreign_keys() {
        let auth = grant(Binding {
            project: foreign,
            source: TEAMS,
        });
        assert_eq!(project.cancel(foreign), Err(Unauthorized));
        assert_eq!(
            project
                .switch_source(foreign, TEAMS, auth, START)
                .unwrap_err(),
            Unauthorized
        );
        assert_eq!(
            project.finish(foreign, report(&run), grant(binding(FILES)), LAST),
            Err(Unauthorized)
        );
    }
    assert!(project
        .finish(key(), report(&run), grant(binding(FILES)), LAST)
        .is_ok());
}

#[test]
fn every_grant_and_report_dimension_must_match_independently() {
    let changed_projects = foreign_keys().map(|project| Binding {
        project,
        source: FILES,
    });
    let changed_sources = [
        Source {
            source_id: 12,
            ..FILES
        },
        Source {
            organization_id: 18,
            ..FILES
        },
        Source {
            scope: ObjectScope::Files { root_id: 24 },
            ..FILES
        },
        TEAMS,
    ]
    .map(binding);
    for foreign in changed_projects.into_iter().chain(changed_sources) {
        assert_eq!(
            MigrationProject::create(key(), FILES, grant(foreign), START).unwrap_err(),
            Unauthorized
        );
        let (mut project, run) = start(FILES);
        assert_eq!(
            project.finish(key(), report(&run), grant(foreign), LAST),
            Err(Unauthorized)
        );
        let (mut project, run) = start(FILES);
        let mismatched = Inventory {
            binding: foreign,
            ..report(&run)
        };
        assert_eq!(
            project.finish(key(), mismatched, grant(binding(FILES)), LAST),
            Err(Unauthorized)
        );
    }
}

#[test]
fn matching_invalid_ids_do_not_make_a_valid_project() {
    for id in [i64::MIN, -1, 0] {
        for project in [
            ProjectKey {
                tenant_id: id,
                ..key()
            },
            ProjectKey {
                project_id: id,
                ..key()
            },
        ] {
            let auth = grant(Binding {
                project,
                source: FILES,
            });
            assert_eq!(
                MigrationProject::create(project, FILES, auth, START).unwrap_err(),
                InvalidId
            );
        }
        for source in [
            Source {
                source_id: id,
                ..FILES
            },
            Source {
                organization_id: id,
                ..FILES
            },
            Source {
                scope: ObjectScope::Files { root_id: id },
                ..FILES
            },
            Source {
                scope: ObjectScope::Teams { team_id: id },
                ..TEAMS
            },
        ] {
            let auth = grant(binding(source));
            assert_eq!(
                MigrationProject::create(key(), source, auth, START).unwrap_err(),
                InvalidId
            );
        }
    }
}

#[test]
fn expiry_is_exclusive_and_checked_against_both_grants_before_counts() {
    let auth = grant(binding(FILES));
    for now in [END, LATER] {
        assert_eq!(
            MigrationProject::create(key(), FILES, auth, now).unwrap_err(),
            ExpiredAuthorization
        );
        let (mut project, run) = start(FILES);
        let renewed = Authorization::Inventory {
            binding: binding(FILES),
            expires_at: LATER,
        };
        let empty = Inventory {
            expected: Some(0),
            observed: 0,
            ..report(&run)
        };
        assert_eq!(
            project.finish(key(), empty, renewed, now),
            Err(ExpiredAuthorization)
        );
    }
    let (mut project, run) = start(FILES);
    let shortened = Authorization::Inventory {
        binding: binding(FILES),
        expires_at: LAST,
    };
    assert_eq!(
        project.finish(key(), report(&run), shortened, LAST),
        Err(ExpiredAuthorization)
    );
    let (mut project, run) = start(FILES);
    assert_eq!(
        project.finish(key(), report(&run), auth, Timestamp::UNIX_EPOCH),
        Err(ClockRegression)
    );
}

#[test]
fn incomplete_is_distinct_from_a_proven_empty_collection() {
    for (complete, expected, observed, denial) in [
        (false, Some(0), 0, IncompleteInventory),
        (false, Some(1), 1, IncompleteInventory),
        (true, None, 0, IncompleteInventory),
        (true, Some(1), 0, IncompleteInventory),
        (true, Some(0), 1, IncompleteInventory),
        (true, Some(2), 1, IncompleteInventory),
        (true, Some(0), 0, EmptyCollection),
    ] {
        let (mut project, run) = start(TEAMS);
        let inventory = Inventory {
            complete,
            expected,
            observed,
            ..report(&run)
        };
        assert_eq!(
            project.finish(key(), inventory, grant(binding(TEAMS)), START),
            Err(denial)
        );
    }
    let (mut project, run) = start(TEAMS);
    let full = Inventory {
        expected: Some(u64::MAX),
        observed: u64::MAX,
        ..report(&run)
    };
    assert_eq!(
        project
            .finish(key(), full, grant(binding(TEAMS)), START)
            .unwrap()
            .get(),
        u64::MAX
    );
}

#[test]
fn cancellation_restart_and_identical_project_recreation_reject_old_work() {
    let (mut project, old) = start(FILES);
    let auth = grant(binding(FILES));
    project.cancel(key()).unwrap();
    assert_eq!(
        project.finish(key(), report(&old), auth, START),
        Err(StaleRun)
    );
    let restarted = project.switch_source(key(), FILES, auth, START).unwrap();
    assert_eq!(
        project.finish(key(), report(&old), auth, START),
        Err(StaleRun)
    );
    let (mut replacement, current) = start(FILES);
    assert_eq!(
        replacement.finish(key(), report(&restarted), auth, START),
        Err(StaleRun)
    );
    assert!(replacement
        .finish(key(), report(&current), auth, START)
        .is_ok());
}

#[test]
fn switching_away_and_back_cannot_resurrect_a_generation() {
    let (mut project, first) = start(FILES);
    let files = grant(binding(FILES));
    let teams = grant(binding(TEAMS));
    let second = project.switch_source(key(), TEAMS, teams, START).unwrap();
    assert_eq!(second.binding(), binding(TEAMS));
    let third = project.switch_source(key(), FILES, files, START).unwrap();
    assert_eq!(
        project.finish(key(), report(&first), files, START),
        Err(StaleRun)
    );
    assert_eq!(
        project.finish(key(), report(&second), teams, START),
        Err(StaleRun)
    );
    assert!(project.finish(key(), report(&third), files, START).is_ok());
}

#[test]
fn failed_source_switch_leaves_no_active_inventory() {
    let (mut project, run) = start(FILES);
    let files = grant(binding(FILES));
    assert_eq!(
        project
            .switch_source(key(), TEAMS, files, START)
            .unwrap_err(),
        Unauthorized
    );
    assert_eq!(
        project.finish(key(), report(&run), files, START),
        Err(StaleRun)
    );
}
