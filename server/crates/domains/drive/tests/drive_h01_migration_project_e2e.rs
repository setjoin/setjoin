//! H01 (#1006) Files inventory after project creation. Platform owns project
//! authorization. Drive receives the approved scope independently of worker pages.

use setjoin_drive::onedrive_preflight::{
    preflight, Audience, CloudFile, Download, EffectiveShare, Page, PreflightError, Protection,
    Role, Scope, SourceState, Version,
};

const APPROVED: Scope<'static> = Scope {
    tenant_id: 17,
    drive_id: "finance",
    root_path: "/Reports",
    snapshot_id: "snapshot-1",
};

const VERSION: Version<'static> = Version {
    id: "1",
    sha256: [7; 32],
};

const FILE: CloudFile<'static> = CloudFile {
    scope: APPROVED,
    object_id: "budget",
    path: "/Reports/Annual/budget.xlsx",
    previous_paths: &[],
    version_count: 1,
    latest_version: VERSION,
    versions: &[VERSION],
    effective_shares: &[],
    state: SourceState::Live {
        desktop_visible: false,
        download: Download::Undownloaded,
    },
    protection: Protection::Unprotected,
    conflict: None,
};

const FIRST: Page<'static> = Page {
    scope: APPROVED,
    cursor: None,
    next: Some("continuation"),
    files: &[FILE],
};

const LAST: Page<'static> = Page {
    scope: APPROVED,
    cursor: FIRST.next,
    next: None,
    files: &[],
};

#[test]
fn only_complete_scans_yield_project_counts() -> Result<(), PreflightError> {
    let report = preflight(APPROVED, &[FIRST, LAST, FIRST])?;
    assert_eq!(report.scope, APPROVED);
    assert_eq!(report.cloud.len(), 1);
    assert_eq!(report.cloud["budget"].file, &FILE);
    assert!(report.desktop_visible.is_empty());

    assert_eq!(
        preflight(APPROVED, &[FIRST]),
        Err(PreflightError::Incomplete)
    );
    let empty = Page {
        cursor: None,
        ..LAST
    };
    assert!(preflight(APPROVED, &[empty])?.cloud.is_empty());
    Ok(())
}

#[test]
fn an_empty_response_cannot_establish_a_missing_source_binding() {
    for scope in [
        Scope {
            tenant_id: 0,
            ..APPROVED
        },
        Scope {
            drive_id: "",
            ..APPROVED
        },
        Scope {
            snapshot_id: "",
            ..APPROVED
        },
    ] {
        let empty = Page {
            scope,
            cursor: None,
            ..LAST
        };
        assert_eq!(preflight(scope, &[empty]), Err(PreflightError::InvalidId));
    }
}

#[test]
fn source_switch_rejects_reused_ids_and_cursors_from_old_scope() -> Result<(), PreflightError> {
    for selected in [
        Scope {
            tenant_id: 18,
            ..APPROVED
        },
        Scope {
            drive_id: "archive",
            ..APPROVED
        },
        Scope {
            root_path: "/Reports/Annual",
            ..APPROVED
        },
        Scope {
            snapshot_id: "snapshot-2",
            ..APPROVED
        },
    ] {
        let files = [CloudFile {
            scope: selected,
            ..FILE
        }];
        let first = Page {
            scope: selected,
            files: &files,
            ..FIRST
        };
        let last = Page {
            scope: selected,
            ..LAST
        };

        for pages in [[FIRST, LAST], [first, LAST]] {
            assert_eq!(
                preflight(selected, &pages),
                Err(PreflightError::OutOfScope),
                "selected source {selected:?}"
            );
        }

        // Relabeling the page alone cannot rebind the object it contains.
        let relabeled = Page {
            scope: selected,
            ..FIRST
        };
        assert_eq!(
            preflight(selected, &[relabeled, last]),
            Err(PreflightError::OutOfScope)
        );
        let report = preflight(selected, &[first, last])?;
        assert_eq!(report.scope, selected);
        assert_eq!(report.cloud["budget"].file, &files[0]);
    }
    Ok(())
}

#[test]
fn foreign_grant_or_rename_invalidates_the_inventory() -> Result<(), PreflightError> {
    let grant = EffectiveShare {
        tenant_id: APPROVED.tenant_id,
        grant_id: "annual-readers",
        audience: Audience::ExternalLink,
        role: Role::Read,
        inherited: true,
    };
    let summary = CloudFile {
        object_id: "summary",
        path: "/Reports/summary.txt",
        previous_paths: &["/Reports/draft.txt"],
        effective_shares: &[grant],
        ..FILE
    };
    let foreign = EffectiveShare {
        tenant_id: 18,
        ..grant
    };
    for file in [
        CloudFile {
            effective_shares: &[foreign],
            ..summary
        },
        CloudFile {
            previous_paths: &["/Reports-old/draft.txt"],
            ..summary
        },
    ] {
        let last = Page {
            files: &[file],
            ..LAST
        };
        assert_eq!(
            preflight(APPROVED, &[FIRST, last]),
            Err(PreflightError::OutOfScope)
        );
    }

    let last = Page {
        files: &[summary],
        ..LAST
    };
    let report = preflight(APPROVED, &[FIRST, last])?;
    assert_eq!(report.cloud.len(), 2);
    assert_eq!(report.external_links.len(), 1);
    assert!(report
        .external_links
        .contains(&("summary", "annual-readers")));
    Ok(())
}
