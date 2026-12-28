//! H02 (#1045). Verify a decoded OneDrive snapshot through the public Drive API.

use setjoin_drive::onedrive_preflight::{
    preflight, Audience, CloudFile, Conflict, Download, EffectiveShare, Page, PreflightError,
    Protection, Role, Scope, SourceState, Version,
};
use std::collections::{BTreeMap, BTreeSet};

const SCOPE: Scope<'static> = Scope {
    tenant_id: 17,
    drive_id: "planning",
    root_path: "/Launch",
    snapshot_id: "snapshot-23",
};
const ORIGINAL: Version<'static> = Version {
    id: "1.0",
    sha256: [1; 32],
};
const EDIT: Version<'static> = Version {
    id: "2.0",
    sha256: [2; 32],
};
// Restoring the original bytes still creates a distinct version.
const RESTORE: Version<'static> = Version {
    id: "3.0",
    sha256: ORIGINAL.sha256,
};
const TEAM: EffectiveShare<'static> = EffectiveShare {
    tenant_id: SCOPE.tenant_id,
    grant_id: "team",
    audience: Audience::Group("planning"),
    role: Role::Write,
    inherited: true,
};
const EXTERNAL: EffectiveShare<'static> = EffectiveShare {
    grant_id: "partners",
    audience: Audience::ExternalLink,
    role: Role::Read,
    ..TEAM
};
const PLAN: CloudFile<'static> = CloudFile {
    scope: SCOPE,
    object_id: "plan",
    path: "/Launch/Final/Plan.txt",
    previous_paths: &["/Launch/Draft.txt", "/Launch/Review/Plan.txt"],
    version_count: 3,
    latest_version: RESTORE,
    versions: &[ORIGINAL, EDIT, RESTORE],
    effective_shares: &[
        EffectiveShare {
            grant_id: "author",
            audience: Audience::User("editor"),
            role: Role::Owner,
            inherited: false,
            ..TEAM
        },
        TEAM,
        EffectiveShare {
            grant_id: "staff",
            audience: Audience::OrganizationLink,
            ..EXTERNAL
        },
        EXTERNAL,
    ],
    state: SourceState::Live {
        desktop_visible: true,
        download: Download::Undownloaded,
    },
    protection: Protection::Unknown,
    conflict: None,
};
const NOTES: CloudFile<'static> = CloudFile {
    scope: SCOPE,
    object_id: "notes",
    path: "/Launch/Notes.txt",
    previous_paths: &[],
    version_count: 1,
    latest_version: ORIGINAL,
    versions: &[ORIGINAL],
    effective_shares: &[EXTERNAL],
    state: SourceState::Live {
        desktop_visible: false,
        download: Download::Blocked,
    },
    protection: Protection::Protected,
    conflict: Some(Conflict::RetentionAndHold),
};
const FIRST: Page<'static> = Page {
    scope: SCOPE,
    cursor: None,
    next: Some("more"),
    files: &[PLAN],
};
const LAST: Page<'static> = Page {
    scope: SCOPE,
    cursor: FIRST.next,
    next: None,
    files: &[NOTES],
};

#[test]
fn overlapping_pages_preserve_history_and_grants_by_id() -> Result<(), PreflightError> {
    // The current plan occupies the path of a previously deleted file.
    let deleted = CloudFile {
        object_id: "old-plan",
        path: PLAN.path,
        state: SourceState::Deleted,
        effective_shares: &[],
        protection: Protection::Unprotected,
        conflict: Some(Conflict::Hold),
        ..NOTES
    };
    let files = [PLAN, NOTES, deleted];
    let last = Page {
        files: &files,
        ..LAST
    };
    let report = preflight(SCOPE, &[FIRST, last, FIRST, last])?;
    assert_eq!(report.scope, SCOPE);
    assert_eq!(report.cloud.len(), 3);
    for (id, parent, name, file) in [
        ("plan", "/Launch/Final", "Plan.txt", &PLAN),
        ("notes", "/Launch", "Notes.txt", &NOTES),
        ("old-plan", "/Launch/Final", "Plan.txt", &deleted),
    ] {
        let row = &report.cloud[id];
        assert_eq!((row.parent_path, row.name), (parent, name));
        assert_eq!(row.file, file);
    }
    assert_eq!(report.desktop_visible, BTreeSet::from(["plan"]));
    assert_eq!(report.unknown_protection, BTreeSet::from(["plan"]));
    assert_eq!(
        report.external_links,
        BTreeSet::from([("plan", "partners"), ("notes", "partners")])
    );
    assert_eq!(
        report.retention_conflicts,
        BTreeMap::from([
            ("notes", Conflict::RetentionAndHold),
            ("old-plan", Conflict::Hold),
        ])
    );
    Ok(())
}

fn reject_last(file: CloudFile<'_>, error: PreflightError) {
    let last = Page {
        files: &[file],
        ..LAST
    };
    assert_eq!(preflight(SCOPE, &[FIRST, last]), Err(error), "{file:?}");
}

#[test]
fn invalid_history_on_a_later_page_rejects_the_snapshot() {
    let copy = CloudFile {
        object_id: "copy",
        path: "/Launch/Copy.txt",
        ..PLAN
    };
    for file in [
        CloudFile {
            version_count: 4,
            ..copy
        },
        CloudFile {
            latest_version: ORIGINAL,
            ..copy
        },
        CloudFile {
            latest_version: Version {
                sha256: EDIT.sha256,
                ..RESTORE
            },
            ..copy
        },
        CloudFile {
            versions: &[ORIGINAL, Version { id: "1.0", ..EDIT }, RESTORE],
            ..copy
        },
    ] {
        reject_last(file, PreflightError::InvalidHistory);
    }
    let missing_digest = Version {
        sha256: [0; 32],
        ..EDIT
    };
    reject_last(
        CloudFile {
            versions: &[ORIGINAL, missing_digest, RESTORE],
            ..copy
        },
        PreflightError::InvalidDigest,
    );
}

#[test]
fn inherited_grants_and_prior_names_must_belong_to_the_approved_snapshot() {
    let foreign = EffectiveShare {
        tenant_id: SCOPE.tenant_id + 1,
        ..EXTERNAL
    };
    reject_last(
        CloudFile {
            effective_shares: &[TEAM, foreign],
            ..NOTES
        },
        PreflightError::OutOfScope,
    );
    let direct = EffectiveShare {
        grant_id: TEAM.grant_id,
        inherited: false,
        ..EXTERNAL
    };
    reject_last(
        CloudFile {
            effective_shares: &[TEAM, direct],
            ..NOTES
        },
        PreflightError::DuplicateGrant,
    );
    reject_last(
        CloudFile {
            previous_paths: &["/Launches/Notes.txt", "/Launch/Draft.txt"],
            ..NOTES
        },
        PreflightError::OutOfScope,
    );
    reject_last(
        CloudFile {
            scope: Scope {
                snapshot_id: "snapshot-24",
                ..SCOPE
            },
            ..NOTES
        },
        PreflightError::OutOfScope,
    );
    reject_last(
        CloudFile {
            path: PLAN.path,
            ..NOTES
        },
        PreflightError::PathCollision,
    );
}

#[test]
fn changed_history_or_access_cannot_overwrite_an_earlier_observation() {
    let mut shares = PLAN.effective_shares.to_vec();
    shares[1].role = Role::Read;
    let revised = Version {
        sha256: [3; 32],
        ..EDIT
    };
    let history = [ORIGINAL, revised, RESTORE];
    for file in [
        CloudFile {
            versions: &history,
            ..PLAN
        },
        CloudFile {
            effective_shares: &shares,
            ..PLAN
        },
    ] {
        reject_last(file, PreflightError::ConflictingObject);
        let retry = Page {
            files: &[file],
            ..FIRST
        };
        assert_eq!(
            preflight(SCOPE, &[FIRST, LAST, retry]),
            Err(PreflightError::ChangedRetry)
        );
    }
}

#[test]
fn only_a_complete_cursor_chain_can_publish_the_inventory() {
    assert_eq!(
        preflight(SCOPE, &[FIRST, FIRST]),
        Err(PreflightError::Incomplete)
    );
    let gap = Page {
        cursor: Some("skipped"),
        ..LAST
    };
    let cycle = Page {
        next: FIRST.next,
        ..LAST
    };
    for page in [gap, cycle] {
        assert_eq!(
            preflight(SCOPE, &[FIRST, page]),
            Err(PreflightError::InvalidCursor)
        );
    }
}
