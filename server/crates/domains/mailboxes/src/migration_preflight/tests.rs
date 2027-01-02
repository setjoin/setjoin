use super::*;

fn actor(id: i64) -> ActorId {
    ActorId::new(id).unwrap()
}

fn scope() -> Scope {
    Scope {
        tenant_id: 7001,
        owner: actor(8123),
        generation: Generation(9),
        manifest_id: 9001,
    }
}

fn access() -> Access {
    let s = scope();
    Access {
        user: (s.owner, s.generation),
        admin: (s.owner, s.generation),
        tenant: Some(s.tenant_id),
        direct: true,
        global_pipeline: true,
    }
}

fn mapping() -> Mapping<'static> {
    Mapping {
        scope: scope(),
        source_id: 101,
        source_address: "A.Tag+one@source.example",
        target_tenant_id: scope().tenant_id,
        target: actor(2222),
        target_address: "a.tag+one@target.example",
    }
}

fn item(workload: Workload, id: i64) -> SourceItem {
    SourceItem {
        scope: scope(),
        key: ItemKey { workload, id },
        owner_source_id: mapping().source_id,
    }
}

fn drive() -> Observation {
    Observation {
        item: item(Workload::OneDrive, 1),
        evidence: Evidence::OneDrive(OneDriveState::Live),
    }
}

fn teams() -> Observation {
    Observation {
        item: item(Workload::Teams, 1),
        evidence: Evidence::Teams(TeamsState::Collected),
    }
}

fn inventory<'a>(mappings: &'a [Mapping<'a>], items: &'a [SourceItem]) -> Inventory<'a> {
    Inventory {
        scope: scope(),
        mappings,
        items,
    }
}

#[test]
fn authority_precedes_validation_and_binds_both_principals() {
    let ok = access();
    let other = (actor(1), scope().generation);
    let stale = (scope().owner, Generation(8));
    for denied in [
        Access {
            direct: false,
            ..ok
        },
        Access {
            global_pipeline: false,
            ..ok
        },
        Access { tenant: None, ..ok },
        Access {
            tenant: Some(1),
            ..ok
        },
        Access { user: other, ..ok },
        Access { admin: other, ..ok },
        Access {
            user: other,
            admin: other,
            ..ok
        },
        Access { user: stale, ..ok },
        Access { admin: stale, ..ok },
        Access {
            user: stale,
            admin: stale,
            ..ok
        },
    ] {
        assert_eq!(
            evaluate(denied, inventory(&[], &[]), &[]).unwrap_err(),
            Denial::Forbidden
        );
    }
}

#[test]
fn invalid_scope_even_when_principals_match() {
    for id in [i64::MIN, -1, 0] {
        assert!(ActorId::new(id).is_err());
        for invalid in [
            Scope {
                tenant_id: id,
                ..scope()
            },
            Scope {
                manifest_id: id,
                ..scope()
            },
            Scope {
                generation: Generation(0),
                ..scope()
            },
        ] {
            let who = (invalid.owner, invalid.generation);
            let auth = Access {
                user: who,
                admin: who,
                tenant: Some(invalid.tenant_id),
                ..access()
            };
            let input = Inventory {
                scope: invalid,
                ..inventory(&[], &[])
            };
            assert_eq!(evaluate(auth, input, &[]).unwrap_err(), Denial::Forbidden);
        }
    }
}

#[test]
fn every_row_is_bound_to_the_same_job_and_tenant() {
    for other in [
        Scope {
            tenant_id: 2,
            ..scope()
        },
        Scope {
            owner: actor(2),
            ..scope()
        },
        Scope {
            generation: Generation(10),
            ..scope()
        },
        Scope {
            manifest_id: 2,
            ..scope()
        },
    ] {
        let foreign = SourceItem {
            scope: other,
            ..drive().item
        };
        let pair = Mapping {
            scope: other,
            ..mapping()
        };
        for result in [
            evaluate(access(), inventory(&[pair], &[drive().item]), &[drive()]),
            evaluate(access(), inventory(&[mapping()], &[foreign]), &[drive()]),
            evaluate(
                access(),
                inventory(&[mapping()], &[drive().item]),
                &[Observation {
                    item: foreign,
                    ..drive()
                }],
            ),
        ] {
            assert_eq!(result.unwrap_err(), Denial::ScopeMismatch);
        }
    }
    for target_tenant_id in [-1, 0, 2] {
        let pair = Mapping {
            target_tenant_id,
            ..mapping()
        };
        assert_eq!(map_identities(scope(), &[pair]), Err(Denial::ScopeMismatch));
    }
}

#[test]
fn source_ids_must_be_positive_and_are_lossless() {
    for id in [i64::MIN, -1, 0] {
        let pair = Mapping {
            source_id: id,
            ..mapping()
        };
        assert_eq!(map_identities(scope(), &[pair]), Err(Denial::InvalidId));
        for bad in [
            item(Workload::OneDrive, id),
            SourceItem {
                owner_source_id: id,
                ..drive().item
            },
        ] {
            assert_eq!(
                evaluate(access(), inventory(&[mapping()], &[bad]), &[drive()]).unwrap_err(),
                Denial::InvalidId
            );
        }
    }
    let pair = Mapping {
        source_id: i64::MAX,
        target: actor(i64::MAX),
        ..mapping()
    };
    let last = SourceItem {
        owner_source_id: i64::MAX,
        ..item(Workload::OneDrive, i64::MAX)
    };
    let report = evaluate(
        access(),
        inventory(&[pair], &[last]),
        &[Observation {
            item: last,
            ..drive()
        }],
    )
    .unwrap();
    assert_eq!(report.targets()[&i64::MAX], actor(i64::MAX));
    assert_eq!(
        report.entries()[&last.key].disposition,
        Disposition::Eligible
    );
}

#[test]
fn strict_ascii_directory_profile_and_octet_boundaries() {
    for bad in [
        "",
        "a",
        "@example.org",
        "a@",
        "a@@example.org",
        " a@example.org",
        "a@example.org ",
        "a\r\n@example.org",
        "a@exam\0ple.org",
        "\u{0430}@example.org",
        "a@éxample.org",
        ".a@example.org",
        "a.@example.org",
        "a..b@example.org",
        "a b@example.org",
        "smtp:a@example.org",
        "a@localhost",
        "a@.example.org",
        "a@example..org",
        "a@example.org.",
        "a@-example.org",
        "a@example-.org",
        "a@ex_ample.org",
        "a@example.123",
    ] {
        assert_eq!(canonical(bad), Err(Denial::InvalidAddress));
    }
    let local = "a".repeat(64);
    let label = "b".repeat(63);
    let max = format!("{local}@{label}.{label}.{}", "c".repeat(61));
    assert_eq!(max.len(), 254);
    assert_eq!(canonical(&max), Ok(max.clone()));
    for bad in [
        format!("{max}c"),
        format!("{local}x@example.org"),
        format!("a@{label}x.org"),
    ] {
        assert_eq!(canonical(&bad), Err(Denial::InvalidAddress));
    }
    for bad in [
        Mapping {
            source_address: "bad",
            ..mapping()
        },
        Mapping {
            target_address: "bad",
            ..mapping()
        },
    ] {
        assert_eq!(map_identities(scope(), &[bad]), Err(Denial::InvalidAddress));
    }
}

#[test]
fn one_address_can_belong_to_only_one_pair_in_either_direction() {
    let a = mapping();
    let b = Mapping {
        source_id: 102,
        target: actor(3333),
        source_address: "atag+one@source.example",
        target_address: "a.tag+two@target.example",
        ..a
    };
    assert_eq!(map_identities(scope(), &[a, b]).unwrap().len(), 2);
    let unchanged = Mapping {
        target_address: "a.tag+ONE@SOURCE.EXAMPLE",
        ..a
    };
    assert_eq!(
        map_identities(scope(), &[unchanged]).unwrap()[&a.source_id],
        a.target
    );
    for conflict in [
        a,
        Mapping {
            source_id: a.source_id,
            ..b
        },
        Mapping {
            target: a.target,
            ..b
        },
        Mapping {
            source_address: "a.tag+ONE@SOURCE.EXAMPLE",
            ..b
        },
        Mapping {
            target_address: "A.TAG+one@TARGET.example",
            ..b
        },
        Mapping {
            source_address: a.target_address,
            ..b
        },
        Mapping {
            target_address: a.source_address,
            ..b
        },
    ] {
        for pairs in [[a, conflict], [conflict, a]] {
            assert_eq!(
                map_identities(scope(), &pairs),
                Err(Denial::IdentityCollision)
            );
        }
    }
}

#[test]
fn omissions_substitutions_and_duplicate_keys_never_balance() {
    let pairs = [mapping()];
    let source = [drive().item, teams().item];
    let input = inventory(&pairs, &source);
    let mut wrong_owner = teams();
    wrong_owner.item.owner_source_id += 1;
    let mut unknown = teams();
    unknown.item.key.id += 1;
    for rows in [
        vec![],
        vec![drive()],
        vec![drive(), teams(), unknown],
        vec![drive(), drive()],
        vec![drive(), wrong_owner],
        vec![drive(), unknown],
    ] {
        assert_eq!(
            evaluate(access(), input, &rows).unwrap_err(),
            Denial::InventoryMismatch
        );
    }
    let duplicate = [drive().item; 2];
    assert_eq!(
        evaluate(access(), inventory(&pairs, &duplicate), &[drive(), drive()]).unwrap_err(),
        Denial::DuplicateItem
    );
    for (first, second) in [(drive(), teams()), (teams(), drive())] {
        let mixed = Observation {
            evidence: second.evidence,
            ..first
        };
        assert_eq!(
            evaluate(access(), input, &[second, mixed]).unwrap_err(),
            Denial::WrongWorkload
        );
    }
}

#[test]
fn single_workload_manifests_retry_independently_with_the_same_item_id() -> Result<(), Denial> {
    let drive = drive();
    let mut teams = teams();
    teams.item.scope.manifest_id += 1;
    teams.evidence = Evidence::Teams(TeamsState::VerifiedEmpty);

    let submit = |row: Observation, evidence| {
        let scope = row.item.scope;
        let input = Inventory {
            scope,
            mappings: &[Mapping { scope, ..mapping() }],
            items: &[row.item],
        };
        evaluate(access(), input, &[Observation { evidence, ..row }])
    };
    let check = |row: Observation, expected, counts| -> Result<(), Denial> {
        let report = submit(row, row.evidence)?;
        assert!(report.scope() == row.item.scope);
        assert_eq!(report.counts(), counts);
        assert_eq!(report.entries().len(), 1);
        let entry = report.entries()[&row.item.key];
        assert_eq!(entry.owner_source_id, row.item.owner_source_id);
        assert_eq!(entry.disposition, expected);
        Ok(())
    };
    let eligible = Counts {
        eligible: 1,
        ..Counts::default()
    };
    let skipped = Counts {
        skipped: 1,
        ..Counts::default()
    };
    let empty = Disposition::Skipped(SkipReason::VerifiedEmpty);
    check(drive, Disposition::Eligible, eligible)?;
    check(teams, empty, skipped)?;
    for (row, other) in [(drive, teams), (teams, drive)] {
        let denial = submit(row, other.evidence).unwrap_err();
        assert_eq!(denial, Denial::WrongWorkload);
        check(drive, Disposition::Eligible, eligible)?;
        check(teams, empty, skipped)?;
    }
    Ok(())
}

#[test]
fn mixed_workloads_keep_exact_reasons_and_account_for_unmapped_owners() {
    use Blocker::*;
    use Disposition::*;
    use Evidence::{OneDrive, Teams};
    use OneDriveState as D;
    use TeamsState as T;

    let cases = [
        (OneDrive(D::Live), Eligible),
        (OneDrive(D::Deleted), Skipped(SkipReason::Tombstone)),
        (OneDrive(D::Blocked), Unmigratable(DownloadBlocked)),
        (
            OneDrive(D::ExternalLinkReview),
            Unmigratable(ExternalLinkReview),
        ),
        (
            OneDrive(D::UnknownProtection),
            Unmigratable(UnknownProtection),
        ),
        (
            OneDrive(D::RetentionConflict),
            Unmigratable(RetentionConflict),
        ),
        (OneDrive(D::Unsupported), Unmigratable(Unsupported)),
        (Teams(T::Collected), Eligible),
        (Teams(T::VerifiedEmpty), Skipped(SkipReason::VerifiedEmpty)),
        (Teams(T::Unreadable), Unmigratable(Unreadable)),
        (Teams(T::NotCollected), Unmigratable(NotCollected)),
        (Teams(T::Partial), Unmigratable(PartialHistory)),
        (Teams(T::RestrictedFile), Unmigratable(RestrictedFile)),
        (Teams(T::Unsupported), Unmigratable(Unsupported)),
    ];
    let mut rows = Vec::new();
    for (index, &(evidence, _)) in cases.iter().enumerate() {
        let workload = match evidence {
            OneDrive(_) => Workload::OneDrive,
            Teams(_) => Workload::Teams,
        };
        rows.push(Observation {
            item: item(workload, index as i64 + 1),
            evidence,
        });
    }
    let mut unmapped = teams();
    unmapped.item.owner_source_id = 999;
    rows.push(unmapped);
    let source: Vec<_> = rows.iter().map(|row| row.item).collect();
    rows.reverse();
    let report = evaluate(access(), inventory(&[mapping()], &source), &rows).unwrap();
    assert!(report.scope() == scope());
    assert_eq!(report.entries().len(), source.len());
    for (item, (_, expected)) in source.iter().zip(cases) {
        let entry = report.entries()[&item.key];
        assert_eq!(entry.owner_source_id, item.owner_source_id);
        assert_eq!(entry.disposition, expected);
    }
    assert!(!report.targets().contains_key(&999));
    assert_eq!(
        report.entries()[&unmapped.item.key].disposition,
        Unmigratable(UnmappedOwner)
    );
    let counts = report.counts();
    assert_eq!(
        counts,
        Counts {
            eligible: 2,
            skipped: 2,
            unmigratable: 11
        }
    );
    assert_eq!(
        counts.eligible + counts.skipped + counts.unmigratable,
        source.len()
    );
}

#[test]
fn empty_or_oversized_snapshots_fail_before_processing() {
    assert_eq!(
        evaluate(access(), inventory(&[mapping()], &[]), &[]).unwrap_err(),
        Denial::InvalidSize
    );
    let rows = [drive()];
    let pairs = vec![mapping(); MAX_IDENTITIES + 1];
    let items = vec![drive().item; MAX_ITEMS + 1];
    for input in [
        inventory(&[], &items[..1]),
        inventory(&pairs[..1], &[]),
        inventory(&pairs, &items[..1]),
        inventory(&pairs[..1], &items),
    ] {
        assert_eq!(
            evaluate(access(), input, &rows).unwrap_err(),
            Denial::InvalidSize
        );
    }
}

#[test]
fn exact_snapshot_limits_are_inclusive() {
    let addresses: Vec<_> = (1..=MAX_IDENTITIES)
        .map(|id| format!("u{id}@example.org"))
        .collect();
    let pairs: Vec<_> = addresses
        .iter()
        .enumerate()
        .map(|(i, address)| {
            let id = i as i64 + 1;
            Mapping {
                source_id: id,
                target: actor(id),
                source_address: address,
                target_address: address,
                ..mapping()
            }
        })
        .collect();
    let items: Vec<_> = (1..=MAX_ITEMS)
        .map(|id| item(Workload::OneDrive, id as i64))
        .collect();
    let rows: Vec<_> = items
        .iter()
        .map(|&item| Observation { item, ..drive() })
        .collect();
    let report = evaluate(access(), inventory(&pairs, &items), &rows).unwrap();
    assert_eq!(report.targets().len(), MAX_IDENTITIES);
    assert_eq!(report.entries().len(), MAX_ITEMS);
    assert_eq!(report.counts().eligible, MAX_ITEMS);
}

#[test]
fn debug_excludes_directory_and_scope() {
    let report = evaluate(
        access(),
        inventory(&[mapping()], &[drive().item]),
        &[drive()],
    )
    .unwrap();
    let debug = format!("{:?} {report:?}", mapping());
    for sensitive in [
        "@",
        "source.example",
        "target.example",
        "7001",
        "8123",
        "9001",
        "2222",
        "101",
    ] {
        assert!(!debug.contains(sensitive));
    }
}
